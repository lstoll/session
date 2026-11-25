package session

import (
	"context"
	"crypto/cipher"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultMaxLifetime is used when both MaxLifetime and IdleTimeout are zero.
	DefaultMaxLifetime = 24 * time.Hour

	// DefaultMaxSize is the default maximum serialized session payload size.
	DefaultMaxSize = 64 << 10 // 64 KiB
)

// CookieConfig configures the session cookie.
type CookieConfig struct {
	// Name is the session cookie name. Defaults to "__Host-session", or
	// "session" when Insecure is true. Explicitly passing a "__Host-" or
	// "__Secure-" name with Insecure: true returns an error from NewManager.
	Name string

	// Path is the cookie path. Defaults to "/". Names starting with
	// "__Host-" require Path "/".
	Path string

	// SameSite sets the cookie SameSite attribute. Defaults to
	// http.SameSiteLaxMode. http.SameSiteNoneMode requires Insecure: false.
	SameSite http.SameSite

	// Insecure allows cookies over plain HTTP. Use only for local
	// development without TLS.
	Insecure bool

	// Persist sets cookie Max-Age from the session's remaining MaxLifetime
	// so the cookie survives browser restarts. Requires MaxLifetime > 0.
	Persist bool
}

// ManagerOptions configures a [Manager].
type ManagerOptions struct {
	// MaxLifetime limits session age measured from CreatedAt. Zero disables
	// the limit. When both MaxLifetime and IdleTimeout are zero,
	// DefaultMaxLifetime is used.
	MaxLifetime time.Duration

	// IdleTimeout ends a session that has not been used for this duration.
	// Zero disables the limit. Load refreshes the store expiry via
	// Store.Touch, rate-limited to a fraction of IdleTimeout.
	IdleTimeout time.Duration

	// MaxSize caps the serialized session payload in bytes. Defaults to
	// DefaultMaxSize.
	MaxSize int

	// Cookie configures the session cookie.
	Cookie CookieConfig

	// IDAuthenticator, when set, authenticates the cookie credential so
	// malformed or forged cookies skip the Store lookup.
	IDAuthenticator Authenticator

	// DBSC enables Device Bound Session Credentials. Nil disables DBSC.
	DBSC *DBSCOptions

	// KeyErrorHandler is called when a stored key value fails to decode.
	// The value is treated as absent.
	KeyErrorHandler func(ctx context.Context, key string, err error)

	// Now returns the current time. Defaults to time.Now.
	Now func() time.Time
}

// Manager loads sessions from a [Store] and persists changes. A Manager is
// safe for concurrent use.
type Manager struct {
	store           Store
	aead            cipher.AEAD
	maxLifetime     time.Duration
	idleTimeout     time.Duration
	maxSize         int
	cookie          CookieConfig
	idAuth          Authenticator
	dbsc            *dbscConfig
	keyErrorHandler func(ctx context.Context, key string, err error)
	now             func() time.Time
}

// NewManager creates a stateful [Manager] backed by store.
func NewManager(store Store, opts ManagerOptions) (*Manager, error) {
	if store == nil {
		return nil, errors.New("session: store is required")
	}
	if opts.MaxLifetime < 0 {
		return nil, errors.New("session: MaxLifetime must not be negative")
	}
	if opts.IdleTimeout < 0 {
		return nil, errors.New("session: IdleTimeout must not be negative")
	}
	if opts.MaxSize < 0 {
		return nil, errors.New("session: MaxSize must not be negative")
	}

	maxLifetime := opts.MaxLifetime
	idleTimeout := opts.IdleTimeout
	if maxLifetime == 0 && idleTimeout == 0 {
		maxLifetime = DefaultMaxLifetime
	}

	maxSize := opts.MaxSize
	if maxSize == 0 {
		maxSize = DefaultMaxSize
	}

	cookie, err := validateCookieConfig(opts.Cookie, maxLifetime)
	if err != nil {
		return nil, err
	}

	dbscCfg, err := validateDBSC(opts.DBSC, cookie, maxLifetime, idleTimeout)
	if err != nil {
		return nil, err
	}

	now := opts.Now
	if now == nil {
		now = time.Now
	}

	return &Manager{
		store:           store,
		maxLifetime:     maxLifetime,
		idleTimeout:     idleTimeout,
		maxSize:         maxSize,
		cookie:          cookie,
		idAuth:          opts.IDAuthenticator,
		dbsc:            dbscCfg,
		keyErrorHandler: opts.KeyErrorHandler,
		now:             now,
	}, nil
}

func validateCookieConfig(cookie CookieConfig, maxLifetime time.Duration) (CookieConfig, error) {
	if cookie.Path == "" {
		cookie.Path = "/"
	}
	if cookie.SameSite == 0 {
		cookie.SameSite = http.SameSiteLaxMode
	}
	if cookie.Name == "" {
		if cookie.Insecure {
			cookie.Name = "session"
		} else {
			cookie.Name = "__Host-session"
		}
	}

	if strings.HasPrefix(cookie.Name, "__Host-") {
		if cookie.Insecure {
			return CookieConfig{}, fmt.Errorf("session: cookie %q cannot be used with Insecure: true", cookie.Name)
		}
		if cookie.Path != "/" {
			return CookieConfig{}, fmt.Errorf("session: cookie %q requires Path \"/\", got %q", cookie.Name, cookie.Path)
		}
	}
	if strings.HasPrefix(cookie.Name, "__Secure-") && cookie.Insecure {
		return CookieConfig{}, fmt.Errorf("session: cookie %q cannot be used with Insecure: true", cookie.Name)
	}
	if cookie.SameSite == http.SameSiteNoneMode && cookie.Insecure {
		return CookieConfig{}, errors.New("session: SameSiteNoneMode cannot be used with Insecure: true")
	}
	if cookie.Persist && maxLifetime == 0 {
		return CookieConfig{}, errors.New("session: Cookie.Persist requires MaxLifetime > 0")
	}
	return cookie, nil
}

// Load reads the request's session from the store (or decrypts the session
// cookie for a cookie manager). Missing, malformed, unauthenticated, or
// expired cookies return a new empty [Session] with nil error. Store failures
// are returned to the caller.
//
// When DBSC is enabled and the session has an enrolled device binding, Load
// validates the short-lived bound cookie. If the bound proof is missing or
// invalid, Load returns an anonymous Session whose Save returns
// [ErrDeviceBindingRequired] (while Renew and Destroy can still replace or
// clear the cookie).
//
// When IdleTimeout is configured on a store-backed Manager, Load may extend
// the record's store expiry via [Store.Touch], rate-limited to a fraction of
// IdleTimeout. For bound sessions, the binding record is touched before the
// session record. Touch errors are ignored.
func (m *Manager) Load(r *http.Request) (*Session, error) {
	if m.aead != nil {
		return m.loadCookie(r)
	}
	ctx := r.Context()
	allowOffer := dbscFirstPartyRequest(r)
	c, err := r.Cookie(m.cookie.Name)
	if err != nil {
		return &Session{mgr: m, ctx: ctx, allowDBSCOffer: allowOffer}, nil
	}

	cred, ok := parseCookieValue(c.Value, m.idAuth)
	if !ok {
		return &Session{mgr: m, ctx: ctx, allowDBSCOffer: allowOffer}, nil
	}

	var keys []string
	if m.dbsc != nil {
		keys = []string{cred.recKey(), cred.bindKey()}
	} else {
		keys = []string{cred.recKey()}
	}

	items, err := m.store.Get(ctx, keys...)
	if err != nil {
		return nil, fmt.Errorf("session: loading session: %w", err)
	}
	if len(items) < 1 || !items[0].Found {
		return &Session{mgr: m, ctx: ctx, allowDBSCOffer: allowOffer}, nil
	}

	item := items[0]
	now := m.now()
	if !item.ExpiresAt.IsZero() && !now.Before(item.ExpiresAt) {
		return &Session{mgr: m, ctx: ctx, allowDBSCOffer: allowOffer}, nil
	}

	rec, err := decodeRecord(item.Value)
	if err != nil {
		return &Session{mgr: m, ctx: ctx, allowDBSCOffer: allowOffer}, nil
	}
	if m.maxLifetime > 0 && !now.Before(rec.createdAt.Add(m.maxLifetime)) {
		return &Session{mgr: m, ctx: ctx, allowDBSCOffer: allowOffer}, nil
	}

	var bind *bindingRecord
	if m.dbsc != nil && len(items) >= 2 && items[1].Found {
		bindItem := items[1]
		if bindItem.ExpiresAt.IsZero() || now.Before(bindItem.ExpiresAt) {
			if decoded, err := decodeBinding(bindItem.Value); err == nil {
				bind = decoded
			}
		}
	}

	if rec.bound && bind == nil {
		// The session record was previously written as bound, but its binding
		// record is gone; fail closed rather than downgrading to unbound.
		return &Session{
			mgr:                 m,
			ctx:                 ctx,
			allowDBSCOffer:      allowOffer,
			unboundMissingProof: true,
		}, nil
	}

	if bind != nil {
		bc, err := r.Cookie(m.dbsc.boundCookieName)
		if err != nil || !m.dbsc.verifyBoundGrant(bc.Value, cred.id, bind.ID, now) {
			return &Session{
				mgr:                 m,
				ctx:                 ctx,
				allowDBSCOffer:      allowOffer,
				unboundMissingProof: true,
			}, nil
		}
	}

	exp := item.ExpiresAt
	if m.idleTimeout > 0 {
		desired := m.expiresAt(now, rec.createdAt)
		threshold := m.idleTimeout / 4
		if exp.IsZero() || desired.Sub(exp) >= threshold {
			touchSession := true
			if bind != nil {
				if touched, err := m.store.Touch(ctx, cred.bindKey(), desired); err != nil || !touched {
					touchSession = false
				}
			}
			if touchSession {
				if touched, err := m.store.Touch(ctx, cred.recKey(), desired); err == nil && touched {
					exp = desired
				}
			}
		}
	}

	return &Session{
		mgr:            m,
		ctx:            ctx,
		cred:           cred,
		rec:            rec,
		expiresAt:      exp,
		binding:        bind,
		deviceBound:    bind != nil,
		allowDBSCOffer: allowOffer,
	}, nil
}

func (m *Manager) expiresAt(now, createdAt time.Time) time.Time {
	var absExp, idleExp time.Time
	if m.maxLifetime > 0 {
		absExp = createdAt.Add(m.maxLifetime)
	}
	if m.idleTimeout > 0 {
		idleExp = now.Add(m.idleTimeout)
	}
	switch {
	case absExp.IsZero():
		return idleExp
	case idleExp.IsZero():
		return absExp
	case idleExp.Before(absExp):
		return idleExp
	default:
		return absExp
	}
}

func (m *Manager) buildCookie(val string, createdAt, now time.Time) *http.Cookie {
	cookie := &http.Cookie{
		Name:     m.cookie.Name,
		Value:    val,
		Path:     m.cookie.Path,
		HttpOnly: true,
		Secure:   !m.cookie.Insecure,
		SameSite: m.cookie.SameSite,
	}
	if m.cookie.Persist {
		remaining := createdAt.Add(m.maxLifetime).Sub(now)
		maxAge := int(remaining.Seconds())
		if maxAge < 1 {
			maxAge = 1
		}
		cookie.MaxAge = maxAge
	}
	return cookie
}

func (m *Manager) writeCookieValue(w http.ResponseWriter, val string, createdAt, now time.Time) {
	setNoStore(w)
	http.SetCookie(w, m.buildCookie(val, createdAt, now))
}

func (m *Manager) clearCookie(w http.ResponseWriter) {
	setNoStore(w)
	http.SetCookie(w, &http.Cookie{
		Name:     m.cookie.Name,
		Value:    "",
		Path:     m.cookie.Path,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   !m.cookie.Insecure,
		SameSite: m.cookie.SameSite,
	})
}

func setNoStore(w http.ResponseWriter) {
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
}
