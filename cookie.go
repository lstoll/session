package session

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

const (
	cookieAADDomain = "session:cookie:v1\x00"
	maxCookieBytes  = 4096
)

// CookieManagerOptions configures a [NewCookieManager] Manager.
type CookieManagerOptions struct {
	// MaxLifetime limits session age measured from CreatedAt. Zero disables
	// the limit. When both MaxLifetime and IdleTimeout are zero,
	// DefaultMaxLifetime is used.
	MaxLifetime time.Duration

	// IdleTimeout ends a session that has not been written for this duration.
	// Zero disables the limit. Because cookie sessions have no server-side
	// state and Load does not emit Set-Cookie, IdleTimeout is only extended
	// on Save and Renew.
	IdleTimeout time.Duration

	// Cookie configures the session cookie.
	Cookie CookieConfig

	// KeyErrorHandler is called when a stored key value fails to decode.
	// The value is treated as absent.
	KeyErrorHandler func(ctx context.Context, key string, err error)

	// Now returns the current time. Defaults to time.Now.
	Now func() time.Time
}

type wireCookieRecord struct {
	CreatedAt time.Time        `json:"created_at"`
	ExpiresAt time.Time        `json:"expires_at,omitzero"`
	Entries   map[string]entry `json:"entries,omitempty"`
}

// NewCookieManager creates a stateless [Manager] that stores the entire
// session in a single encrypted cookie using aead, which must be safe for
// concurrent use. [NewRotatingAESGCM] provides a rotation-aware cipher.AEAD.
//
// # Caveats
//
// Compared to a store-backed [NewManager]:
//   - Size limit: the encoded Set-Cookie header must fit within 4 KiB
//     (Save and Renew return [ErrTooLarge] otherwise).
//   - No server-side revocation: [Session.Destroy] and [Session.Renew] only
//     expire or replace the current client's cookie; any previously copied
//     cookie remains valid until its lifetime expires.
//   - Replay: a client can replay any earlier unexpired cookie, rolling back
//     changes (including [Key.Take] deletions).
//   - Concurrency: whole-session last-writer-wins across concurrent requests.
//   - IdleTimeout: reads via [Manager.Load] do not emit Set-Cookie, so
//     IdleTimeout is only extended on Save or Renew.
//   - No DBSC: Device Bound Session Credentials require server-side state to
//     prevent downgrade/replay and are not supported ([Session.OfferDeviceBinding]
//     returns [ErrUnsupported]).
func NewCookieManager(aead cipher.AEAD, opts CookieManagerOptions) (*Manager, error) {
	if aead == nil {
		return nil, errors.New("session: aead is required")
	}
	if opts.MaxLifetime < 0 {
		return nil, errors.New("session: MaxLifetime must not be negative")
	}
	if opts.IdleTimeout < 0 {
		return nil, errors.New("session: IdleTimeout must not be negative")
	}

	maxLifetime := opts.MaxLifetime
	idleTimeout := opts.IdleTimeout
	if maxLifetime == 0 && idleTimeout == 0 {
		maxLifetime = DefaultMaxLifetime
	}

	cookie, err := validateCookieConfig(opts.Cookie, maxLifetime)
	if err != nil {
		return nil, err
	}

	now := opts.Now
	if now == nil {
		now = time.Now
	}

	return &Manager{
		aead:            aead,
		maxLifetime:     maxLifetime,
		idleTimeout:     idleTimeout,
		cookie:          cookie,
		keyErrorHandler: opts.KeyErrorHandler,
		now:             now,
	}, nil
}

func (m *Manager) cookieAAD() []byte {
	return []byte(cookieAADDomain + m.cookie.Name)
}

func (m *Manager) sealCookieRecord(rec *record, exp time.Time) (string, error) {
	plain, err := json.Marshal(wireCookieRecord{
		CreatedAt: rec.createdAt.UTC(),
		ExpiresAt: exp.UTC(),
		Entries:   rec.entries,
	})
	if err != nil {
		return "", fmt.Errorf("session: marshaling cookie session: %w", err)
	}

	nonceSize := m.aead.NonceSize()
	out := make([]byte, 1+nonceSize, 1+nonceSize+len(plain)+m.aead.Overhead())
	out[0] = wireVersionV1
	nonce := out[1 : 1+nonceSize]
	if nonceSize > 0 {
		if _, err := rand.Read(nonce); err != nil {
			return "", fmt.Errorf("session: generating AEAD nonce: %w", err)
		}
	}
	out = m.aead.Seal(out, nonce, plain, m.cookieAAD())
	return base64.RawURLEncoding.EncodeToString(out), nil
}

func (m *Manager) openCookieRecord(val string) (*record, time.Time, error) {
	raw, err := base64.RawURLEncoding.DecodeString(val)
	if err != nil {
		return nil, time.Time{}, err
	}
	nonceSize := m.aead.NonceSize()
	if len(raw) < 1+nonceSize+m.aead.Overhead() {
		return nil, time.Time{}, errors.New("session: cookie ciphertext too short")
	}
	if raw[0] != wireVersionV1 {
		return nil, time.Time{}, fmt.Errorf("session: unsupported cookie version %d", raw[0])
	}
	nonce := raw[1 : 1+nonceSize]
	ciphertext := raw[1+nonceSize:]
	plain, err := m.aead.Open(nil, nonce, ciphertext, m.cookieAAD())
	if err != nil {
		return nil, time.Time{}, err
	}
	var w wireCookieRecord
	if err := json.Unmarshal(plain, &w); err != nil {
		return nil, time.Time{}, err
	}
	if w.CreatedAt.IsZero() {
		return nil, time.Time{}, errors.New("session: cookie record missing created_at")
	}
	return &record{createdAt: w.CreatedAt, entries: w.Entries}, w.ExpiresAt, nil
}

func (m *Manager) loadCookie(r *http.Request) (*Session, error) {
	ctx := r.Context()
	c, err := r.Cookie(m.cookie.Name)
	if err != nil {
		return &Session{mgr: m, ctx: ctx}, nil
	}
	rec, exp, err := m.openCookieRecord(c.Value)
	if err != nil {
		return &Session{mgr: m, ctx: ctx}, nil
	}
	now := m.now()
	if !exp.IsZero() && !now.Before(exp) {
		return &Session{mgr: m, ctx: ctx}, nil
	}
	if m.maxLifetime > 0 && !now.Before(rec.createdAt.Add(m.maxLifetime)) {
		return &Session{mgr: m, ctx: ctx}, nil
	}
	return &Session{
		mgr:       m,
		ctx:       ctx,
		rec:       rec,
		expiresAt: exp,
	}, nil
}

func (m *Manager) writeEncryptedCookie(w http.ResponseWriter, rec *record, exp, now time.Time) error {
	val, err := m.sealCookieRecord(rec, exp)
	if err != nil {
		return err
	}
	cookie := m.buildCookie(val, rec.createdAt, now)
	if len(cookie.String()) > maxCookieBytes {
		return ErrTooLarge
	}
	setNoStore(w)
	http.SetCookie(w, cookie)
	return nil
}
