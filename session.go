package session

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// Session is one request's view of a session. Load one with [Manager.Load].
// A zero-value &Session{} is valid for in-memory [Key] operations in unit
// tests; calling Save, Renew, or Destroy on a detached Session returns
// [ErrDetached]. A Session is not safe for concurrent use.
type Session struct {
	mgr       *Manager
	ctx       context.Context
	cred      credential
	rec       *record
	expiresAt time.Time
	pending   map[string]change
	dead      error
}

// RenewOption configures [Session.Renew].
type RenewOption interface {
	applyRenew(*renewConfig)
}

type renewConfig struct {
	freshLifetime bool
}

type renewOptionFunc func(*renewConfig)

func (f renewOptionFunc) applyRenew(c *renewConfig) { f(c) }

// WithFreshLifetime resets CreatedAt to the current time during [Session.Renew],
// starting a fresh MaxLifetime in one atomic operation (for example, at login
// when transitioning from an anonymous pre-login session).
func WithFreshLifetime() RenewOption {
	return renewOptionFunc(func(c *renewConfig) { c.freshLifetime = true })
}

// IsNew reports whether the session has no stored state. It becomes false
// only on a successful Save or Renew, and true only on a successful Destroy.
func (s *Session) IsNew() bool {
	return s.rec == nil
}

// CreatedAt returns when the session started. MaxLifetime is measured from
// it. It returns the zero time for a new session.
func (s *Session) CreatedAt() time.Time {
	if s.rec == nil {
		return time.Time{}
	}
	return s.rec.createdAt
}

// DeviceBound reports whether this session has an enrolled DBSC device and
// this request presented a valid bound proof.
func (s *Session) DeviceBound() bool {
	return false
}

func (s *Session) now() time.Time {
	if s.mgr != nil {
		return s.mgr.now()
	}
	return time.Now()
}

func (s *Session) reportKeyError(key string, err error) {
	if s.mgr == nil || s.mgr.keyErrorHandler == nil {
		return
	}
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	s.mgr.keyErrorHandler(ctx, key, err)
}

func (s *Session) checkPendingErrors() error {
	for _, ch := range s.pending {
		if ch.err != nil {
			return ch.err
		}
	}
	return nil
}

func (s *Session) buildEntries(now time.Time) map[string]entry {
	var out map[string]entry
	if s.rec != nil {
		for k, e := range s.rec.entries {
			if !e.ExpiresAt.IsZero() && !now.Before(e.ExpiresAt) {
				continue
			}
			if out == nil {
				out = make(map[string]entry, len(s.rec.entries))
			}
			out[k] = e
		}
	}
	for k, ch := range s.pending {
		if ch.deleted {
			delete(out, k)
			continue
		}
		if !ch.expiresAt.IsZero() && !now.Before(ch.expiresAt) {
			delete(out, k)
			continue
		}
		if out == nil {
			out = make(map[string]entry, len(s.pending))
		}
		out[k] = entry{
			Value:     ch.value,
			ExpiresAt: ch.expiresAt,
		}
	}
	return out
}

func (s *Session) isExpiredAt(now time.Time) bool {
	if s.rec == nil {
		return false
	}
	if !s.expiresAt.IsZero() && !now.Before(s.expiresAt) {
		return true
	}
	if s.mgr.maxLifetime > 0 && !now.Before(s.rec.createdAt.Add(s.mgr.maxLifetime)) {
		return true
	}
	return false
}

// Save persists pending changes to storage and sets the session cookie when
// creating a new session. Concurrent saves are last-writer-wins.
//
// Save is a no-op when there are no pending changes, or on a new session when
// pending changes leave no keys (use Renew to establish an empty session).
func (s *Session) Save(ctx context.Context, w http.ResponseWriter) error {
	if s.mgr == nil {
		return ErrDetached
	}
	if s.dead != nil {
		return s.dead
	}
	if len(s.pending) == 0 {
		return nil
	}
	if err := s.checkPendingErrors(); err != nil {
		return err
	}

	now := s.mgr.now()
	if s.isExpiredAt(now) {
		s.dead = ErrExpired
		return ErrExpired
	}

	entries := s.buildEntries(now)
	if s.IsNew() && len(entries) == 0 {
		s.pending = nil
		return nil
	}

	createdAt := now
	if !s.IsNew() {
		createdAt = s.rec.createdAt
	}
	exp := s.mgr.expiresAt(now, createdAt)
	newRec := &record{createdAt: createdAt, entries: entries}
	encoded, err := encodeRecord(newRec)
	if err != nil {
		return err
	}
	if len(encoded) > s.mgr.maxSize {
		return ErrTooLarge
	}

	if s.IsNew() {
		cred, err := newCredential()
		if err != nil {
			return err
		}
		cookieVal, err := formatCookieValue(cred, s.mgr.idAuth)
		if err != nil {
			return err
		}
		added, err := s.mgr.store.Add(ctx, cred.recKey(), exp, encoded)
		if err != nil {
			return err
		}
		if !added {
			return errors.New("session: credential collision")
		}
		s.mgr.writeCookieValue(w, cookieVal, createdAt, now)
		s.cred = cred
		s.rec = newRec
		s.expiresAt = exp
		s.pending = nil
		return nil
	}

	replaced, err := s.mgr.store.Replace(ctx, s.cred.recKey(), exp, encoded)
	if err != nil {
		return err
	}
	if !replaced {
		s.dead = ErrRevoked
		return ErrRevoked
	}
	s.rec = newRec
	s.expiresAt = exp
	s.pending = nil
	return nil
}

// Renew replaces the session credential and saves pending changes. Use it
// when the authenticated identity changes, such as at login, so a credential
// issued before the change cannot be reused. On a new session it creates the
// session even with no keys set.
//
// Renew preserves CreatedAt by default; pass [WithFreshLifetime] to start a
// fresh MaxLifetime.
//
// Renew adds the new record before deleting the old record, so a failure on
// Add leaves the existing session intact. If another request already renewed
// or destroyed the old credential, Renew cleans up the unused record and
// returns [ErrRevoked].
func (s *Session) Renew(ctx context.Context, w http.ResponseWriter, opts ...RenewOption) error {
	if s.mgr == nil {
		return ErrDetached
	}
	if s.dead != nil {
		return s.dead
	}
	if err := s.checkPendingErrors(); err != nil {
		return err
	}

	var cfg renewConfig
	for _, o := range opts {
		o.applyRenew(&cfg)
	}

	now := s.mgr.now()
	if !s.IsNew() && s.isExpiredAt(now) {
		s.dead = ErrExpired
		return ErrExpired
	}

	entries := s.buildEntries(now)
	createdAt := now
	if !s.IsNew() && !cfg.freshLifetime {
		createdAt = s.rec.createdAt
	}
	exp := s.mgr.expiresAt(now, createdAt)
	newRec := &record{createdAt: createdAt, entries: entries}
	encoded, err := encodeRecord(newRec)
	if err != nil {
		return err
	}
	if len(encoded) > s.mgr.maxSize {
		return ErrTooLarge
	}

	if s.IsNew() {
		cred, err := newCredential()
		if err != nil {
			return err
		}
		cookieVal, err := formatCookieValue(cred, s.mgr.idAuth)
		if err != nil {
			return err
		}
		added, err := s.mgr.store.Add(ctx, cred.recKey(), exp, encoded)
		if err != nil {
			return err
		}
		if !added {
			return errors.New("session: credential collision")
		}
		s.mgr.writeCookieValue(w, cookieVal, createdAt, now)
		s.cred = cred
		s.rec = newRec
		s.expiresAt = exp
		s.pending = nil
		return nil
	}

	newCred, err := s.cred.rotateSecret()
	if err != nil {
		return err
	}
	cookieVal, err := formatCookieValue(newCred, s.mgr.idAuth)
	if err != nil {
		return err
	}
	added, err := s.mgr.store.Add(ctx, newCred.recKey(), exp, encoded)
	if err != nil {
		return err
	}
	if !added {
		return errors.New("session: credential collision")
	}

	deleted, err := s.mgr.store.Delete(ctx, s.cred.recKey())
	if err != nil {
		return err
	}
	if deleted == 0 {
		_, _ = s.mgr.store.Delete(ctx, newCred.recKey())
		s.dead = ErrRevoked
		return ErrRevoked
	}

	s.mgr.writeCookieValue(w, cookieVal, createdAt, now)
	s.cred = newCred
	s.rec = newRec
	s.expiresAt = exp
	s.pending = nil
	return nil
}

// Destroy deletes the session from storage, expires its cookie, and discards
// pending changes (including encoding errors). The Session is then new and
// empty, including after ErrRevoked or ErrExpired.
func (s *Session) Destroy(ctx context.Context, w http.ResponseWriter) error {
	if s.mgr == nil {
		return ErrDetached
	}
	if !s.IsNew() && s.dead == nil {
		if _, err := s.mgr.store.Delete(ctx, s.cred.recKey()); err != nil {
			return err
		}
	}
	s.cred = credential{}
	s.rec = nil
	s.expiresAt = time.Time{}
	s.pending = nil
	s.dead = nil
	s.mgr.clearCookie(w)
	return nil
}
