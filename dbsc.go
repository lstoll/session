package session

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"lds.li/session/internal/dbscproof"
)

const (
	defaultDBSCRegistrationPath = "/dbsc/register"
	defaultDBSCRefreshPath      = "/dbsc/refresh"
	dbscChallengeTTL            = 2 * time.Minute
	dbscNonceBytes              = 16

	dbscRegDomain   = "session:dbsc-reg:v1\x00"
	dbscRefDomain   = "session:dbsc-ref:v1\x00"
	dbscGrantDomain = "session:dbsc-grant:v1\x00"
)

// DBSCOptions configures Device Bound Session Credentials on a [Manager].
// DBSC binds a session to a device key; it does not authenticate a user and
// does not replace CSRF protection.
type DBSCOptions struct {
	// GrantAuthenticator signs the short-lived bound-session cookie and
	// registration/refresh challenges. Every instance must share the same
	// keys. Required.
	GrantAuthenticator Authenticator

	// RefreshInterval is how often the device must prove possession of its
	// key. Must be > 0 and shorter than MaxLifetime (if set) and IdleTimeout
	// (if set). Typical values are 5 to 15 minutes. Required.
	RefreshInterval time.Duration

	// Origin is the HTTPS origin the binding is scoped to, such as
	// "https://example.com". Required.
	Origin string

	// RegistrationPath and RefreshPath are the endpoints the browser posts
	// proofs to. They default to "/dbsc/register" and "/dbsc/refresh", must
	// start with "/", and must differ.
	RegistrationPath string
	RefreshPath      string
}

type dbscConfig struct {
	auth             Authenticator
	refreshInterval  time.Duration
	origin           string
	registrationPath string
	refreshPath      string
	boundCookieName  string
}

type bindingRecord struct {
	ID        string    `json:"id"`
	Algorithm string    `json:"alg"`
	PublicJWK []byte    `json:"jwk"`
	CreatedAt time.Time `json:"created_at"`
}

func validateDBSC(opts *DBSCOptions, cookie CookieConfig, maxLifetime, idleTimeout time.Duration) (*dbscConfig, error) {
	if opts == nil {
		return nil, nil
	}
	if opts.GrantAuthenticator == nil {
		return nil, errors.New("session: DBSC.GrantAuthenticator is required")
	}
	if opts.RefreshInterval <= 0 {
		return nil, errors.New("session: DBSC.RefreshInterval must be positive")
	}
	if maxLifetime > 0 && opts.RefreshInterval >= maxLifetime {
		return nil, errors.New("session: DBSC.RefreshInterval must be shorter than MaxLifetime")
	}
	if idleTimeout > 0 && opts.RefreshInterval >= idleTimeout {
		return nil, errors.New("session: DBSC.RefreshInterval must be shorter than IdleTimeout")
	}

	u, err := url.Parse(opts.Origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("session: DBSC.Origin must be an https origin, got %q", opts.Origin)
	}
	origin := "https://" + u.Host

	regPath := opts.RegistrationPath
	if regPath == "" {
		regPath = defaultDBSCRegistrationPath
	}
	refPath := opts.RefreshPath
	if refPath == "" {
		refPath = defaultDBSCRefreshPath
	}
	if !strings.HasPrefix(regPath, "/") || !strings.HasPrefix(refPath, "/") {
		return nil, errors.New("session: DBSC paths must start with \"/\"")
	}
	if regPath == refPath {
		return nil, errors.New("session: DBSC RegistrationPath and RefreshPath must differ")
	}

	return &dbscConfig{
		auth:             opts.GrantAuthenticator,
		refreshInterval:  opts.RefreshInterval,
		origin:           origin,
		registrationPath: regPath,
		refreshPath:      refPath,
		boundCookieName:  cookie.Name + "-bound",
	}, nil
}

func encodeBinding(b *bindingRecord) ([]byte, error) {
	body, err := json.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("session: marshaling binding: %w", err)
	}
	out := make([]byte, 1+len(body))
	out[0] = wireVersionV1
	copy(out[1:], body)
	return out, nil
}

func decodeBinding(raw []byte) (*bindingRecord, error) {
	if len(raw) < 2 {
		return nil, errors.New("session: binding record too short")
	}
	if raw[0] != wireVersionV1 {
		return nil, fmt.Errorf("session: unsupported binding version %d", raw[0])
	}
	var b bindingRecord
	if err := json.Unmarshal(raw[1:], &b); err != nil {
		return nil, fmt.Errorf("session: unmarshaling binding: %w", err)
	}
	if b.ID == "" || b.Algorithm == "" || len(b.PublicJWK) == 0 {
		return nil, errors.New("session: incomplete binding record")
	}
	return &b, nil
}

// signToken encodes length-prefixed fields and signs domain || payload.
func signToken(auth Authenticator, domain string, fields ...[]byte) (string, error) {
	size := 0
	for _, f := range fields {
		if len(f) > 0xffff {
			return "", errors.New("session: token field too large")
		}
		size += 2 + len(f)
	}
	payload := make([]byte, 0, size)
	var lenBuf [2]byte
	for _, f := range fields {
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(f)))
		payload = append(payload, lenBuf[:]...)
		payload = append(payload, f...)
	}

	msg := make([]byte, len(domain)+len(payload))
	copy(msg, domain)
	copy(msg[len(domain):], payload)

	mac, err := auth.Authenticate(msg)
	if err != nil {
		return "", fmt.Errorf("session: signing token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(mac), nil
}

func verifyToken(auth Authenticator, domain, token string, wantFields int) ([][]byte, bool) {
	pStr, mStr, ok := strings.Cut(token, ".")
	if !ok || strings.Contains(mStr, ".") {
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(pStr)
	if err != nil {
		return nil, false
	}
	mac, err := base64.RawURLEncoding.DecodeString(mStr)
	if err != nil {
		return nil, false
	}

	msg := make([]byte, len(domain)+len(payload))
	copy(msg, domain)
	copy(msg[len(domain):], payload)
	if err := auth.Verify(msg, mac); err != nil {
		return nil, false
	}

	fields := make([][]byte, 0, wantFields)
	for len(payload) > 0 {
		if len(payload) < 2 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(payload[:2]))
		payload = payload[2:]
		if len(payload) < n {
			return nil, false
		}
		fields = append(fields, payload[:n])
		payload = payload[n:]
	}
	if len(fields) != wantFields {
		return nil, false
	}
	return fields, true
}

func (c *dbscConfig) issueRegistrationChallenge(sessionID string, now time.Time) (string, error) {
	nonce := make([]byte, dbscNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ts := strconv.FormatInt(now.UnixNano(), 10)
	return signToken(c.auth, dbscRegDomain, []byte(sessionID), []byte(ts), nonce)
}

func (c *dbscConfig) verifyRegistrationChallenge(token, sessionID string, now time.Time) bool {
	fields, ok := verifyToken(c.auth, dbscRegDomain, token, 3)
	if !ok || string(fields[0]) != sessionID {
		return false
	}
	ns, err := strconv.ParseInt(string(fields[1]), 10, 64)
	if err != nil {
		return false
	}
	issuedAt := time.Unix(0, ns)
	if issuedAt.After(now.Add(time.Minute)) {
		return false
	}
	return now.Before(issuedAt.Add(dbscChallengeTTL))
}

func (c *dbscConfig) issueRefreshChallenge(sessionID, bindingID string, now time.Time) (string, error) {
	nonce := make([]byte, dbscNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ts := strconv.FormatInt(now.UnixNano(), 10)
	return signToken(c.auth, dbscRefDomain, []byte(sessionID), []byte(bindingID), []byte(ts), nonce)
}

func (c *dbscConfig) verifyRefreshChallenge(token, sessionID, bindingID string, now time.Time) bool {
	fields, ok := verifyToken(c.auth, dbscRefDomain, token, 4)
	if !ok || string(fields[0]) != sessionID || string(fields[1]) != bindingID {
		return false
	}
	ns, err := strconv.ParseInt(string(fields[2]), 10, 64)
	if err != nil {
		return false
	}
	issuedAt := time.Unix(0, ns)
	if issuedAt.After(now.Add(time.Minute)) {
		return false
	}
	return now.Before(issuedAt.Add(dbscChallengeTTL))
}

func (c *dbscConfig) issueBoundGrant(sessionID, bindingID string, now time.Time) (string, error) {
	nonce := make([]byte, dbscNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	exp := strconv.FormatInt(now.Add(c.refreshInterval).UnixNano(), 10)
	return signToken(c.auth, dbscGrantDomain, []byte(sessionID), []byte(bindingID), []byte(exp), nonce)
}

func (c *dbscConfig) verifyBoundGrant(token, sessionID, bindingID string, now time.Time) bool {
	fields, ok := verifyToken(c.auth, dbscGrantDomain, token, 4)
	if !ok || string(fields[0]) != sessionID || string(fields[1]) != bindingID {
		return false
	}
	ns, err := strconv.ParseInt(string(fields[2]), 10, 64)
	if err != nil {
		return false
	}
	return now.Before(time.Unix(0, ns))
}

// DBSCHandler returns an http.Handler that serves the DBSC registration and
// refresh endpoints. If DBSC is not configured on the Manager, the handler
// responds with 404 Not Found.
func (m *Manager) DBSCHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.dbsc == nil {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case m.dbsc.registrationPath:
			m.handleDBSCRegistration(w, r)
		case m.dbsc.refreshPath:
			m.handleDBSCRefresh(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

func (m *Manager) handleDBSCRegistration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	if !dbscFirstPartyRequest(r) {
		http.Error(w, "cross-site registration rejected", http.StatusForbidden)
		return
	}

	cred, rec, recExp, existingBind, status := m.loadForDBSC(r)
	if status != 0 {
		http.Error(w, http.StatusText(status), status)
		return
	}

	compact := dbscSessionResponseHeader(r)
	if compact == "" {
		http.Error(w, "missing registration proof", http.StatusUnauthorized)
		return
	}
	reg, err := dbscproof.VerifyRegistration(compact)
	if err != nil {
		http.Error(w, "invalid registration proof", http.StatusUnauthorized)
		return
	}

	now := m.now()
	if !m.dbsc.verifyRegistrationChallenge(reg.Challenge, cred.id, now) {
		http.Error(w, "invalid or expired registration challenge", http.StatusUnauthorized)
		return
	}

	if existingBind != nil {
		if existingBind.Algorithm == reg.Key.Algorithm && bytes.Equal(existingBind.PublicJWK, reg.Key.JWK) {
			m.writeDBSCInstructionsAndCookie(w, cred.id, existingBind.ID, now)
			return
		}
		http.Error(w, "session already bound to a different key", http.StatusConflict)
		return
	}

	bindID, err := randomToken(sessionIDBytes)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	newBind := &bindingRecord{
		ID:        bindID,
		Algorithm: reg.Key.Algorithm,
		PublicJWK: reg.Key.JWK,
		CreatedAt: now.UTC(),
	}
	encoded, err := encodeBinding(newBind)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	bindExp := recExp
	if bindExp.IsZero() {
		bindExp = m.expiresAt(now, rec.createdAt)
	}
	added, err := m.store.Add(r.Context(), cred.bindKey(), bindExp, encoded)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if !added {
		// Another registration raced and won; check whether it used the same key.
		items, err := m.store.Get(r.Context(), cred.bindKey())
		if err != nil || len(items) != 1 || !items[0].Found {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		winner, err := decodeBinding(items[0].Value)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		if winner.Algorithm == reg.Key.Algorithm && bytes.Equal(winner.PublicJWK, reg.Key.JWK) {
			m.writeDBSCInstructionsAndCookie(w, cred.id, winner.ID, now)
			return
		}
		http.Error(w, "session already bound to a different key", http.StatusConflict)
		return
	}

	m.writeDBSCInstructionsAndCookie(w, cred.id, newBind.ID, now)
}

func (m *Manager) handleDBSCRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	if !dbscFirstPartyRequest(r) {
		http.Error(w, "cross-site refresh rejected", http.StatusForbidden)
		return
	}

	cred, _, _, bind, status := m.loadForDBSC(r)
	if status != 0 {
		http.Error(w, http.StatusText(status), status)
		return
	}
	if bind == nil {
		http.Error(w, "session not device-bound", http.StatusUnauthorized)
		return
	}

	if reqID, hasID := dbscSessionIDHeader(r); hasID && reqID != bind.ID {
		http.Error(w, "session identifier mismatch", http.StatusUnauthorized)
		return
	}

	now := m.now()
	compact := dbscSessionResponseHeader(r)
	if compact == "" {
		m.writeDBSCRefreshChallenge(w, cred.id, bind.ID, now)
		return
	}

	jti, err := dbscproof.VerifyRefresh(compact, dbscproof.RegisteredKey{
		Algorithm: bind.Algorithm,
		JWK:       bind.PublicJWK,
	})
	if err != nil {
		http.Error(w, "invalid refresh proof", http.StatusUnauthorized)
		return
	}

	if !m.dbsc.verifyRefreshChallenge(jti, cred.id, bind.ID, now) {
		m.writeDBSCRefreshChallenge(w, cred.id, bind.ID, now)
		return
	}

	m.writeDBSCInstructionsAndCookie(w, cred.id, bind.ID, now)
}

func (m *Manager) loadForDBSC(r *http.Request) (credential, *record, time.Time, *bindingRecord, int) {
	c, err := r.Cookie(m.cookie.Name)
	if err != nil {
		return credential{}, nil, time.Time{}, nil, http.StatusUnauthorized
	}
	cred, ok := parseCookieValue(c.Value, m.idAuth)
	if !ok {
		return credential{}, nil, time.Time{}, nil, http.StatusUnauthorized
	}

	items, err := m.store.Get(r.Context(), cred.recKey(), cred.bindKey())
	if err != nil {
		return credential{}, nil, time.Time{}, nil, http.StatusInternalServerError
	}
	if len(items) != 2 || !items[0].Found {
		return credential{}, nil, time.Time{}, nil, http.StatusUnauthorized
	}

	now := m.now()
	recItem := items[0]
	if !recItem.ExpiresAt.IsZero() && !now.Before(recItem.ExpiresAt) {
		return credential{}, nil, time.Time{}, nil, http.StatusUnauthorized
	}
	rec, err := decodeRecord(recItem.Value)
	if err != nil {
		return credential{}, nil, time.Time{}, nil, http.StatusUnauthorized
	}
	if m.maxLifetime > 0 && !now.Before(rec.createdAt.Add(m.maxLifetime)) {
		return credential{}, nil, time.Time{}, nil, http.StatusUnauthorized
	}

	var bind *bindingRecord
	bindItem := items[1]
	if bindItem.Found && (bindItem.ExpiresAt.IsZero() || now.Before(bindItem.ExpiresAt)) {
		if decoded, err := decodeBinding(bindItem.Value); err == nil {
			bind = decoded
		}
	}
	return cred, rec, recItem.ExpiresAt, bind, 0
}

func (m *Manager) writeDBSCRefreshChallenge(w http.ResponseWriter, sessionID, bindingID string, now time.Time) {
	challenge, err := m.dbsc.issueRefreshChallenge(sessionID, bindingID, now)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	setNoStore(w)
	w.Header().Set("Secure-Session-Challenge", sfString(challenge)+`;id=`+sfString(bindingID))
	w.WriteHeader(http.StatusForbidden)
}

func (m *Manager) writeDBSCInstructionsAndCookie(w http.ResponseWriter, sessionID, bindingID string, now time.Time) {
	grant, err := m.dbsc.issueBoundGrant(sessionID, bindingID, now)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	body, err := m.dbscInstructions(bindingID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	maxAge := int(m.dbsc.refreshInterval.Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	setNoStore(w)
	http.SetCookie(w, &http.Cookie{
		Name:     m.dbsc.boundCookieName,
		Value:    grant,
		Path:     m.cookie.Path,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   !m.cookie.Insecure,
		SameSite: m.cookie.SameSite,
	})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (m *Manager) dbscInstructions(bindingID string) ([]byte, error) {
	instructions := map[string]any{
		"session_identifier": bindingID,
		"refresh_url":        m.dbsc.refreshPath,
		"scope": map[string]any{
			"origin":              m.dbsc.origin,
			"include_site":        false,
			"scope_specification": []any{},
		},
		"credentials": []map[string]string{{
			"type":       "cookie",
			"name":       m.dbsc.boundCookieName,
			"attributes": m.dbscCookieAttributes(),
		}},
	}
	return json.Marshal(instructions)
}

func (m *Manager) dbscCookieAttributes() string {
	var b strings.Builder
	if m.cookie.Path != "" {
		b.WriteString("Path=")
		b.WriteString(m.cookie.Path)
		b.WriteString("; ")
	}
	b.WriteString("HttpOnly")
	if !m.cookie.Insecure {
		b.WriteString("; Secure")
	}
	switch m.cookie.SameSite {
	case http.SameSiteStrictMode:
		b.WriteString("; SameSite=Strict")
	case http.SameSiteNoneMode:
		b.WriteString("; SameSite=None")
	default:
		b.WriteString("; SameSite=Lax")
	}
	return b.String()
}

func (m *Manager) offerDBSCRegistration(w http.ResponseWriter, sessionID string, now time.Time) {
	challenge, err := m.dbsc.issueRegistrationChallenge(sessionID, now)
	if err != nil {
		return
	}
	setNoStore(w)
	w.Header().Set("Secure-Session-Registration", dbscRegistrationHeader(m.dbsc.registrationPath, challenge))
}

func (m *Manager) clearBoundCookie(w http.ResponseWriter) {
	if m.dbsc == nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     m.dbsc.boundCookieName,
		Value:    "",
		Path:     m.cookie.Path,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   !m.cookie.Insecure,
		SameSite: m.cookie.SameSite,
	})
}

func dbscRegistrationHeader(path, challenge string) string {
	return `(` + dbscproof.RegistrationAlgorithms() + `);path=` + sfString(path) + `;challenge=` + sfString(challenge)
}

func sfString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func parseSFString(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '"' {
		return "", false
	}
	var value strings.Builder
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			rest := strings.TrimSpace(s[i+1:])
			return value.String(), rest == "" || strings.HasPrefix(rest, ";")
		case c == '\\':
			i++
			if i >= len(s) || (s[i] != '\\' && s[i] != '"') {
				return "", false
			}
			value.WriteByte(s[i])
		case c < 0x20 || c > 0x7e:
			return "", false
		default:
			value.WriteByte(c)
		}
	}
	return "", false
}

func dbscFirstPartyRequest(r *http.Request) bool {
	if r == nil {
		return true
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
		return true
	default:
		return false
	}
}

func dbscSessionResponseHeader(r *http.Request) string {
	raw := strings.TrimSpace(r.Header.Get("Secure-Session-Response"))
	value, ok := parseSFString(raw)
	if !ok {
		if strings.Count(raw, ".") == 2 && !strings.ContainsAny(raw, " \t\r\n") {
			return raw
		}
		return ""
	}
	return value
}

func dbscSessionIDHeader(r *http.Request) (string, bool) {
	raw := strings.TrimSpace(r.Header.Get("Sec-Secure-Session-Id"))
	if value, ok := parseSFString(raw); ok {
		return value, value != ""
	}
	if raw == "" || len(raw) > 128 || strings.ContainsAny(raw, " \t\r\n\";,") {
		return "", false
	}
	return raw, true
}
