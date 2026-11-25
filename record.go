package session

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	wireVersionV1 byte = 1

	sessionIDBytes     = 16
	sessionSecretBytes = 32

	idAuthDomain   = "session:id:v1\x00"
	idHashDomain   = "session:id-hash:v1\x00"
	credHashDomain = "session:cred-hash:v1\x00"
)

// record is a decoded session record.
type record struct {
	createdAt time.Time
	entries   map[string]entry
	bound     bool
}

type wireRecord struct {
	CreatedAt time.Time        `json:"created_at"`
	Entries   map[string]entry `json:"entries,omitempty"`
	Bound     bool             `json:"bound,omitempty"`
}

type entry struct {
	Value     json.RawMessage `json:"v"`
	ExpiresAt time.Time       `json:"exp,omitzero"`
}

// change is one pending key mutation on a Session.
type change struct {
	value     json.RawMessage
	expiresAt time.Time
	deleted   bool
	err       error
}

func encodeRecord(r *record) ([]byte, error) {
	w := wireRecord{
		CreatedAt: r.createdAt.UTC(),
		Entries:   r.entries,
		Bound:     r.bound,
	}
	body, err := json.Marshal(w)
	if err != nil {
		return nil, fmt.Errorf("session: marshaling record: %w", err)
	}
	out := make([]byte, 1+len(body))
	out[0] = wireVersionV1
	copy(out[1:], body)
	return out, nil
}

func decodeRecord(b []byte) (*record, error) {
	if len(b) < 2 {
		return nil, errors.New("session: record too short")
	}
	if b[0] != wireVersionV1 {
		return nil, fmt.Errorf("session: unsupported record version %d", b[0])
	}
	var w wireRecord
	if err := json.Unmarshal(b[1:], &w); err != nil {
		return nil, fmt.Errorf("session: unmarshaling record: %w", err)
	}
	if w.CreatedAt.IsZero() {
		return nil, errors.New("session: record missing created_at")
	}
	return &record{
		createdAt: w.CreatedAt,
		entries:   w.Entries,
		bound:     w.Bound,
	}, nil
}

// credential is the server-side session credential carried in the cookie.
type credential struct {
	id     string
	secret string
}

func newCredential() (credential, error) {
	id, err := randomToken(sessionIDBytes)
	if err != nil {
		return credential{}, err
	}
	secret, err := randomToken(sessionSecretBytes)
	if err != nil {
		return credential{}, err
	}
	return credential{id: id, secret: secret}, nil
}

func (c credential) rotateSecret() (credential, error) {
	secret, err := randomToken(sessionSecretBytes)
	if err != nil {
		return credential{}, err
	}
	return credential{id: c.id, secret: secret}, nil
}

func (c credential) raw() string {
	return c.id + "." + c.secret
}

func (c credential) idHash() string {
	h := sha256.New()
	h.Write([]byte(idHashDomain))
	h.Write([]byte(c.id))
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

func (c credential) credHash() string {
	h := sha256.New()
	h.Write([]byte(credHashDomain))
	h.Write([]byte(c.id))
	h.Write([]byte{'.'})
	h.Write([]byte(c.secret))
	return hex.EncodeToString(h.Sum(nil))
}

// recKey returns the store key for the session record. It shares the
// s:{<idHash>}: Redis Cluster hash tag with bindKey while remaining unique
// per (id, secret) credential.
func (c credential) recKey() string {
	return "s:{" + c.idHash() + "}:rec:" + c.credHash()
}

// bindKey returns the store key for the session's DBSC device binding.
func (c credential) bindKey() string {
	return "s:{" + c.idHash() + "}:bind"
}

func formatCookieValue(c credential, auth Authenticator) (string, error) {
	raw := c.raw()
	if auth == nil {
		return raw, nil
	}
	mac, err := auth.Authenticate([]byte(idAuthDomain + raw))
	if err != nil {
		return "", fmt.Errorf("session: authenticating cookie credential: %w", err)
	}
	return raw + "." + base64.RawURLEncoding.EncodeToString(mac), nil
}

func parseCookieValue(val string, auth Authenticator) (credential, bool) {
	parts := strings.Split(val, ".")
	if auth == nil {
		if len(parts) != 2 {
			return credential{}, false
		}
	} else {
		if len(parts) != 3 {
			return credential{}, false
		}
		mac, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			return credential{}, false
		}
		if err := auth.Verify([]byte(idAuthDomain+parts[0]+"."+parts[1]), mac); err != nil {
			return credential{}, false
		}
	}

	idBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(idBytes) != sessionIDBytes {
		return credential{}, false
	}
	secretBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(secretBytes) != sessionSecretBytes {
		return credential{}, false
	}
	return credential{id: parts[0], secret: parts[1]}, true
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("session: generating random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
