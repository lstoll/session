package session

import (
	"encoding/json"
	"fmt"
	"time"
)

// Key names one session entry and fixes its Go type. Create keys with
// [NewKey], normally as package-level variables owned by one package.
//
// Values are encoded as JSON, so T must round-trip through encoding/json.
// A stored value that no longer decodes as T (for example after a schema
// change) is treated as absent and reported to ManagerOptions.KeyErrorHandler.
type Key[T any] struct {
	name   string
	maxAge time.Duration
}

// KeyOption configures a [Key].
type KeyOption interface {
	applyKey(*keyConfig)
}

type keyConfig struct {
	maxAge time.Duration
}

type keyOptionFunc func(*keyConfig)

func (f keyOptionFunc) applyKey(c *keyConfig) { f(c) }

// KeyMaxAge limits how long a value lives after it is set. An expired value
// is treated as absent and pruned on the next write. The session's own
// lifetime still applies.
func KeyMaxAge(d time.Duration) KeyOption {
	return keyOptionFunc(func(c *keyConfig) { c.maxAge = d })
}

// NewKey returns a [Key] for name. Names must be 1–128 bytes of printable
// ASCII without spaces. NewKey panics if name is invalid or if KeyMaxAge is
// negative.
//
// NewKey keeps no process-global registry; give each persisted key name one
// owning package (typically by prefixing names with the package name).
func NewKey[T any](name string, opts ...KeyOption) *Key[T] {
	if err := validateKeyName(name); err != nil {
		panic(err)
	}
	var cfg keyConfig
	for _, o := range opts {
		o.applyKey(&cfg)
	}
	if cfg.maxAge < 0 {
		panic(fmt.Sprintf("session: key %q has negative max age", name))
	}
	return &Key[T]{name: name, maxAge: cfg.maxAge}
}

func validateKeyName(name string) error {
	if name == "" || len(name) > 128 {
		return fmt.Errorf("session: key name must be 1-128 bytes, got %d", len(name))
	}
	for i := range len(name) {
		if name[i] < 0x21 || name[i] > 0x7e {
			return fmt.Errorf("session: key name %q must be printable ASCII without spaces", name)
		}
	}
	return nil
}

// Name returns the key's persisted name.
func (k *Key[T]) Name() string { return k.name }

// Get returns an independent copy of the key's value in sess. ok is false
// when the key is unset, expired, failed to encode on a pending Set, or fails
// to decode from stored bytes.
//
// Get reflects changes made earlier in the request, including unsaved ones.
func (k *Key[T]) Get(sess *Session) (v T, ok bool) {
	now := sess.now()
	if ch, hasPending := sess.pending[k.name]; hasPending {
		if ch.deleted || ch.err != nil {
			return v, false
		}
		if !ch.expiresAt.IsZero() && !now.Before(ch.expiresAt) {
			return v, false
		}
		if err := json.Unmarshal(ch.value, &v); err != nil {
			sess.reportKeyError(k.name, err)
			var zero T
			return zero, false
		}
		return v, true
	}

	if sess.rec == nil {
		return v, false
	}
	e, exists := sess.rec.entries[k.name]
	if !exists {
		return v, false
	}
	if !e.ExpiresAt.IsZero() && !now.Before(e.ExpiresAt) {
		return v, false
	}
	if err := json.Unmarshal(e.Value, &v); err != nil {
		sess.reportKeyError(k.name, err)
		var zero T
		return zero, false
	}
	return v, true
}

// Set records v as the key's value. v is encoded immediately, so later
// mutations to v are not included unless Set is called again.
//
// An encoding error belongs to this pending change: Save and Renew return it
// before writing anything, Get returns (zero, false) without calling
// KeyErrorHandler, a later Set or Delete of the same key replaces it, and
// Destroy discards it.
//
// Set only changes the request's view; call Save or Renew to persist it.
func (k *Key[T]) Set(sess *Session, v T) {
	if sess.pending == nil {
		sess.pending = make(map[string]change)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		sess.pending[k.name] = change{err: fmt.Errorf("session: encoding key %q: %w", k.name, err)}
		return
	}
	var exp time.Time
	if k.maxAge > 0 {
		exp = sess.now().Add(k.maxAge)
	}
	sess.pending[k.name] = change{
		value:     raw,
		expiresAt: exp,
	}
}

// Delete removes the key from sess. Call Save or Renew to persist it.
func (k *Key[T]) Delete(sess *Session) {
	if sess.pending == nil {
		sess.pending = make(map[string]change)
	}
	sess.pending[k.name] = change{deleted: true}
}

// Take returns the key's value and deletes it from the request's view, as
// Get followed by Delete. Call Save to persist the deletion.
//
// Take is local to the request's view and does not guarantee single
// consumption across concurrent requests. It is suitable for flash messages
// and non-critical UI state; flows requiring strict cross-request single use
// need their own atomic primitive.
func (k *Key[T]) Take(sess *Session) (v T, ok bool) {
	v, ok = k.Get(sess)
	if ok {
		k.Delete(sess)
	}
	return v, ok
}
