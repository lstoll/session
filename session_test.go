package session

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type hookStore struct {
	base Store

	mu         sync.Mutex
	getCalls   int
	addCalls   int
	repCalls   int
	touchCalls int
	delCalls   int

	onGet     func(ctx context.Context, keys ...string) ([]Item, error)
	onAdd     func(ctx context.Context, key string, expiresAt time.Time, value []byte) (bool, error)
	onReplace func(ctx context.Context, key string, expiresAt time.Time, value []byte) (bool, error)
	onTouch   func(ctx context.Context, key string, expiresAt time.Time) (bool, error)
	onDelete  func(ctx context.Context, keys ...string) (int, error)
}

func (h *hookStore) Get(ctx context.Context, keys ...string) ([]Item, error) {
	h.mu.Lock()
	h.getCalls++
	fn := h.onGet
	h.mu.Unlock()
	if fn != nil {
		return fn(ctx, keys...)
	}
	return h.base.Get(ctx, keys...)
}

func (h *hookStore) Add(ctx context.Context, key string, expiresAt time.Time, value []byte) (bool, error) {
	h.mu.Lock()
	h.addCalls++
	fn := h.onAdd
	h.mu.Unlock()
	if fn != nil {
		return fn(ctx, key, expiresAt, value)
	}
	return h.base.Add(ctx, key, expiresAt, value)
}

func (h *hookStore) Replace(ctx context.Context, key string, expiresAt time.Time, value []byte) (bool, error) {
	h.mu.Lock()
	h.repCalls++
	fn := h.onReplace
	h.mu.Unlock()
	if fn != nil {
		return fn(ctx, key, expiresAt, value)
	}
	return h.base.Replace(ctx, key, expiresAt, value)
}

func (h *hookStore) Touch(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
	h.mu.Lock()
	h.touchCalls++
	fn := h.onTouch
	h.mu.Unlock()
	if fn != nil {
		return fn(ctx, key, expiresAt)
	}
	return h.base.Touch(ctx, key, expiresAt)
}

func (h *hookStore) Delete(ctx context.Context, keys ...string) (int, error) {
	h.mu.Lock()
	h.delCalls++
	fn := h.onDelete
	h.mu.Unlock()
	if fn != nil {
		return fn(ctx, keys...)
	}
	return h.base.Delete(ctx, keys...)
}

func firstCookie(t *testing.T, rec *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func reqWithCookie(c *http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	if c != nil {
		r.AddCookie(c)
	}
	return r
}

func TestDetachedSessionKeys(t *testing.T) {
	type payload struct {
		Items []string `json:"items"`
	}
	k := NewKey[payload]("test.payload")
	sess := &Session{}

	if !sess.IsNew() {
		t.Fatal("expected zero-value Session to be new")
	}
	if !sess.CreatedAt().IsZero() {
		t.Fatal("expected zero CreatedAt")
	}
	if _, ok := k.Get(sess); ok {
		t.Fatal("expected absent key")
	}

	in := payload{Items: []string{"a", "b"}}
	k.Set(sess, in)
	// Mutating input after Set must not affect stored value.
	in.Items[0] = "mutated"

	got, ok := k.Get(sess)
	if !ok || len(got.Items) != 2 || got.Items[0] != "a" {
		t.Fatalf("unexpected Get result: %+v, ok=%v", got, ok)
	}
	// Mutating output of Get must not affect subsequent Gets.
	got.Items[0] = "mutated2"
	got2, ok := k.Get(sess)
	if !ok || got2.Items[0] != "a" {
		t.Fatalf("Get returned aliased slice: %+v", got2)
	}

	taken, ok := k.Take(sess)
	if !ok || taken.Items[0] != "a" {
		t.Fatalf("unexpected Take result: %+v, ok=%v", taken, ok)
	}
	if _, ok := k.Get(sess); ok {
		t.Fatal("expected key absent after Take")
	}

	w := httptest.NewRecorder()
	if err := sess.Save(context.Background(), w); !errors.Is(err, ErrDetached) {
		t.Fatalf("Save on detached session = %v, want ErrDetached", err)
	}
	if err := sess.Renew(context.Background(), w); !errors.Is(err, ErrDetached) {
		t.Fatalf("Renew on detached session = %v, want ErrDetached", err)
	}
	if err := sess.Destroy(context.Background(), w); !errors.Is(err, ErrDetached) {
		t.Fatalf("Destroy on detached session = %v, want ErrDetached", err)
	}
}

func TestNewKeyValidationAndNoGlobalRegistry(t *testing.T) {
	// Same name with different types must not panic (supports schema tests).
	k1 := NewKey[string]("dup.name")
	k2 := NewKey[int]("dup.name")
	if k1.Name() != "dup.name" || k2.Name() != "dup.name" {
		t.Fatal("unexpected key names")
	}

	for _, bad := range []string{"", "has space", "has\ttab", strings.Repeat("a", 129)} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("expected panic for invalid key name %q", bad)
				}
			}()
			_ = NewKey[string](bad)
		}()
	}

	func() {
		defer func() {
			if recover() == nil {
				t.Error("expected panic for negative KeyMaxAge")
			}
		}()
		_ = NewKey[string]("neg", KeyMaxAge(-time.Second))
	}()
}

func TestNewManagerValidation(t *testing.T) {
	store := NewMemoryStore()

	if _, err := NewManager(nil, ManagerOptions{}); err == nil {
		t.Fatal("expected error for nil store")
	}
	if _, err := NewManager(store, ManagerOptions{MaxLifetime: -time.Second}); err == nil {
		t.Fatal("expected error for negative MaxLifetime")
	}
	if _, err := NewManager(store, ManagerOptions{IdleTimeout: -time.Second}); err == nil {
		t.Fatal("expected error for negative IdleTimeout")
	}
	if _, err := NewManager(store, ManagerOptions{MaxSize: -1}); err == nil {
		t.Fatal("expected error for negative MaxSize")
	}

	// Default cookie names based on Insecure flag.
	mSec, err := NewManager(store, ManagerOptions{})
	if err != nil {
		t.Fatalf("NewManager secure default: %v", err)
	}
	if mSec.cookie.Name != "__Host-session" {
		t.Fatalf("got cookie name %q, want __Host-session", mSec.cookie.Name)
	}

	mInsec, err := NewManager(store, ManagerOptions{Cookie: CookieConfig{Insecure: true}})
	if err != nil {
		t.Fatalf("NewManager insecure default: %v", err)
	}
	if mInsec.cookie.Name != "session" {
		t.Fatalf("got cookie name %q, want session", mInsec.cookie.Name)
	}

	// Explicit __Host- / __Secure- with Insecure: true must fail fast.
	if _, err := NewManager(store, ManagerOptions{Cookie: CookieConfig{Name: "__Host-s", Insecure: true}}); err == nil {
		t.Fatal("expected error for __Host- with Insecure: true")
	}
	if _, err := NewManager(store, ManagerOptions{Cookie: CookieConfig{Name: "__Host-s", Path: "/app"}}); err == nil {
		t.Fatal("expected error for __Host- with non-root path")
	}
	if _, err := NewManager(store, ManagerOptions{Cookie: CookieConfig{Name: "__Secure-s", Insecure: true}}); err == nil {
		t.Fatal("expected error for __Secure- with Insecure: true")
	}
	if _, err := NewManager(store, ManagerOptions{Cookie: CookieConfig{SameSite: http.SameSiteNoneMode, Insecure: true}}); err == nil {
		t.Fatal("expected error for SameSiteNone with Insecure: true")
	}
	if _, err := NewManager(store, ManagerOptions{
		IdleTimeout: time.Hour,
		Cookie:      CookieConfig{Persist: true},
	}); err == nil {
		t.Fatal("expected error for Persist without MaxLifetime")
	}
}

func TestLifecycleSaveRenewDestroy(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
	mem := newMemoryStore(clk.Now)
	hs := &hookStore{base: mem}

	mgr, err := NewManager(hs, ManagerOptions{
		MaxLifetime: 2 * time.Hour,
		IdleTimeout: 30 * time.Minute,
		Cookie:      CookieConfig{Persist: true},
		Now:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	userKey := NewKey[string]("auth.user")

	// New session: Save with no changes is a no-op.
	sess, err := mgr.Load(reqWithCookie(nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	w := httptest.NewRecorder()
	if err := sess.Save(context.Background(), w); err != nil {
		t.Fatalf("empty Save: %v", err)
	}
	if !sess.IsNew() || firstCookie(t, w, "__Host-session") != nil {
		t.Fatal("empty Save should not persist or set cookie")
	}

	// Set + Delete on new session -> Save is a no-op.
	userKey.Set(sess, "alice")
	userKey.Delete(sess)
	w = httptest.NewRecorder()
	if err := sess.Save(context.Background(), w); err != nil {
		t.Fatalf("cancelled Save: %v", err)
	}
	if !sess.IsNew() || firstCookie(t, w, "__Host-session") != nil {
		t.Fatal("Save with no resulting keys should not persist")
	}

	// Save with value creates session and sets cookie + Cache-Control: no-store.
	userKey.Set(sess, "alice")
	w = httptest.NewRecorder()
	if err := sess.Save(context.Background(), w); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if sess.IsNew() {
		t.Fatal("expected IsNew() == false after Save")
	}
	if !sess.CreatedAt().Equal(clk.Now()) {
		t.Fatalf("CreatedAt = %v, want %v", sess.CreatedAt(), clk.Now())
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	c1 := firstCookie(t, w, "__Host-session")
	if c1 == nil || !c1.HttpOnly || !c1.Secure || c1.SameSite != http.SameSiteLaxMode || c1.MaxAge != 7200 {
		t.Fatalf("unexpected cookie: %+v", c1)
	}

	// Reload on second request.
	sess2, err := mgr.Load(reqWithCookie(c1))
	if err != nil {
		t.Fatalf("Load c1: %v", err)
	}
	if sess2.IsNew() {
		t.Fatal("expected existing session")
	}
	if u, ok := userKey.Get(sess2); !ok || u != "alice" {
		t.Fatalf("Get = %q, %v; want alice, true", u, ok)
	}

	// Existing session Save with no pending changes is a no-op (no Replace call).
	repBefore := hs.repCalls
	if err := sess2.Save(context.Background(), httptest.NewRecorder()); err != nil {
		t.Fatalf("noop Save: %v", err)
	}
	if hs.repCalls != repBefore {
		t.Fatal("noop Save should not call Store.Replace")
	}

	// Renew preserves CreatedAt by default, rotates credential, revokes old.
	clk.Advance(10 * time.Minute)
	w = httptest.NewRecorder()
	if err := sess2.Renew(context.Background(), w); err != nil {
		t.Fatalf("Renew: %v", err)
	}
	if !sess2.CreatedAt().Equal(sess.CreatedAt()) {
		t.Fatalf("Renew changed CreatedAt: got %v, want %v", sess2.CreatedAt(), sess.CreatedAt())
	}
	c2 := firstCookie(t, w, "__Host-session")
	if c2 == nil || c2.Value == c1.Value {
		t.Fatal("Renew did not rotate cookie value")
	}
	// Old cookie is now invalid.
	oldSess, err := mgr.Load(reqWithCookie(c1))
	if err != nil {
		t.Fatalf("Load old cookie: %v", err)
	}
	if !oldSess.IsNew() {
		t.Fatal("old cookie should be revoked after Renew")
	}

	// Renew with WithFreshLifetime resets CreatedAt.
	clk.Advance(10 * time.Minute)
	sess3, err := mgr.Load(reqWithCookie(c2))
	if err != nil {
		t.Fatalf("Load c2: %v", err)
	}
	w = httptest.NewRecorder()
	if err := sess3.Renew(context.Background(), w, WithFreshLifetime()); err != nil {
		t.Fatalf("Renew WithFreshLifetime: %v", err)
	}
	if !sess3.CreatedAt().Equal(clk.Now()) {
		t.Fatalf("Renew WithFreshLifetime CreatedAt = %v, want %v", sess3.CreatedAt(), clk.Now())
	}
	c3 := firstCookie(t, w, "__Host-session")

	// Destroy revokes server-side and expires cookie.
	w = httptest.NewRecorder()
	if err := sess3.Destroy(context.Background(), w); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if !sess3.IsNew() {
		t.Fatal("expected IsNew() == true after Destroy")
	}
	delCookie := firstCookie(t, w, "__Host-session")
	if delCookie == nil || delCookie.MaxAge != -1 {
		t.Fatalf("expected expired cookie after Destroy, got %+v", delCookie)
	}
	afterDestroy, err := mgr.Load(reqWithCookie(c3))
	if err != nil {
		t.Fatalf("Load after Destroy: %v", err)
	}
	if !afterDestroy.IsNew() {
		t.Fatal("copied cookie should be revoked after Destroy")
	}
}

func TestEncodingAndDecodingErrors(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
	mem := newMemoryStore(clk.Now)

	var reportedKey string
	var reportedErr error
	mgr, err := NewManager(mem, ManagerOptions{
		Now: clk.Now,
		KeyErrorHandler: func(_ context.Context, key string, err error) {
			reportedKey = key
			reportedErr = err
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	floatKey := NewKey[float64]("score")
	strKey := NewKey[string]("score") // same persisted name, different type

	sess, _ := mgr.Load(reqWithCookie(nil))
	floatKey.Set(sess, math.NaN()) // json.Marshal fails on NaN

	// Get after failed Set returns (0, false) without calling KeyErrorHandler.
	if _, ok := floatKey.Get(sess); ok {
		t.Fatal("expected Get false after failed Set")
	}
	if reportedErr != nil {
		t.Fatalf("KeyErrorHandler should not be called on encode error, got %v", reportedErr)
	}

	// Save returns encoding error and does not persist.
	if err := sess.Save(context.Background(), httptest.NewRecorder()); err == nil {
		t.Fatal("expected Save to fail on encoding error")
	}
	if !sess.IsNew() {
		t.Fatal("failed Save must leave session new")
	}

	// Replacing with a valid value clears the error.
	floatKey.Set(sess, 42.5)
	w := httptest.NewRecorder()
	if err := sess.Save(context.Background(), w); err != nil {
		t.Fatalf("Save after fix: %v", err)
	}
	c := firstCookie(t, w, "__Host-session")

	// Schema mismatch on load reports to KeyErrorHandler and returns absent.
	sess2, _ := mgr.Load(reqWithCookie(c))
	if _, ok := strKey.Get(sess2); ok {
		t.Fatal("expected schema mismatch Get to return false")
	}
	if reportedKey != "score" || reportedErr == nil {
		t.Fatalf("expected KeyErrorHandler for 'score', got key=%q err=%v", reportedKey, reportedErr)
	}
}

func TestKeyMaxAgeAndMaxSize(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
	mem := newMemoryStore(clk.Now)
	mgr, err := NewManager(mem, ManagerOptions{
		MaxSize: 128,
		Now:     clk.Now,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	shortKey := NewKey[string]("short", KeyMaxAge(5*time.Minute))
	bigKey := NewKey[string]("big")

	sess, _ := mgr.Load(reqWithCookie(nil))
	shortKey.Set(sess, "hello")
	w := httptest.NewRecorder()
	if err := sess.Save(context.Background(), w); err != nil {
		t.Fatalf("Save: %v", err)
	}
	c := firstCookie(t, w, "__Host-session")

	clk.Advance(5 * time.Minute)
	sess2, _ := mgr.Load(reqWithCookie(c))
	if _, ok := shortKey.Get(sess2); ok {
		t.Fatal("expected key expired after KeyMaxAge")
	}

	bigKey.Set(sess2, strings.Repeat("x", 200))
	if err := sess2.Save(context.Background(), httptest.NewRecorder()); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Save oversized = %v, want ErrTooLarge", err)
	}
}

func TestIDAuthenticatorSkipsStoreOnForgedCookie(t *testing.T) {
	mem := NewMemoryStore()
	hs := &hookStore{base: mem}
	auth, err := NewHMACSHA256Authenticator(make([]byte, 32))
	if err != nil {
		t.Fatalf("NewHMACSHA256Authenticator: %v", err)
	}
	mgr, err := NewManager(hs, ManagerOptions{IDAuthenticator: auth})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	forged := &http.Cookie{Name: "__Host-session", Value: "forged.cookie.value"}
	sess, err := mgr.Load(reqWithCookie(forged))
	if err != nil {
		t.Fatalf("Load forged: %v", err)
	}
	if !sess.IsNew() {
		t.Fatal("expected new session for forged cookie")
	}
	if hs.getCalls != 0 {
		t.Fatalf("expected 0 store Get calls for forged cookie, got %d", hs.getCalls)
	}

	// Valid cookie works end-to-end.
	k := NewKey[string]("k")
	k.Set(sess, "ok")
	w := httptest.NewRecorder()
	if err := sess.Save(context.Background(), w); err != nil {
		t.Fatalf("Save: %v", err)
	}
	c := firstCookie(t, w, "__Host-session")
	sess2, err := mgr.Load(reqWithCookie(c))
	if err != nil {
		t.Fatalf("Load valid: %v", err)
	}
	if v, ok := k.Get(sess2); !ok || v != "ok" {
		t.Fatalf("got %q, %v; want ok, true", v, ok)
	}
}

func TestIdleTouchDoesNotClobberConcurrentSave(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
	mem := newMemoryStore(clk.Now)
	hs := &hookStore{base: mem}

	mgr, err := NewManager(hs, ManagerOptions{
		MaxLifetime: 4 * time.Hour,
		IdleTimeout: 40 * time.Minute,
		Now:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	k := NewKey[string]("k")

	// Create initial session.
	s0, _ := mgr.Load(reqWithCookie(nil))
	k.Set(s0, "v1")
	w := httptest.NewRecorder()
	if err := s0.Save(context.Background(), w); err != nil {
		t.Fatalf("Save v1: %v", err)
	}
	c := firstCookie(t, w, "__Host-session")

	// Advance past idleTouchThreshold (10m) so next Load will Touch.
	clk.Advance(15 * time.Minute)

	// Load request A (will Save v2) before Touch runs for request B.
	sA, err := mgr.Load(reqWithCookie(c))
	if err != nil {
		t.Fatalf("Load sA: %v", err)
	}

	// Advance another 15m so request B will trigger Touch.
	clk.Advance(15 * time.Minute)
	// Interleave: inside B's Touch, run A's Save("v2") first, then let B's Touch finish.
	hs.onTouch = func(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
		k.Set(sA, "v2")
		if err := sA.Save(ctx, httptest.NewRecorder()); err != nil {
			t.Errorf("concurrent Save v2 failed: %v", err)
		}
		return mem.Touch(ctx, key, expiresAt)
	}

	if _, err := mgr.Load(reqWithCookie(c)); err != nil {
		t.Fatalf("Load sB: %v", err)
	}
	hs.onTouch = nil

	// Verify A's Save("v2") was NOT overwritten by B's read-only Touch.
	sC, err := mgr.Load(reqWithCookie(c))
	if err != nil {
		t.Fatalf("Load sC: %v", err)
	}
	if v, ok := k.Get(sC); !ok || v != "v2" {
		t.Fatalf("got %q, %v; want v2 (Touch clobbered Save!)", v, ok)
	}
}

func TestConcurrencyRenewAndDestroyRaces(t *testing.T) {
	t.Run("StaleSaveAfterRenew", func(t *testing.T) {
		mem := NewMemoryStore()
		mgr, _ := NewManager(mem, ManagerOptions{})
		k := NewKey[string]("k")

		s0, _ := mgr.Load(reqWithCookie(nil))
		k.Set(s0, "init")
		w := httptest.NewRecorder()
		_ = s0.Save(context.Background(), w)
		c := firstCookie(t, w, "__Host-session")

		sA, _ := mgr.Load(reqWithCookie(c))
		sB, _ := mgr.Load(reqWithCookie(c))

		if err := sA.Renew(context.Background(), httptest.NewRecorder()); err != nil {
			t.Fatalf("sA.Renew: %v", err)
		}
		k.Set(sB, "stale")
		if err := sB.Save(context.Background(), httptest.NewRecorder()); !errors.Is(err, ErrRevoked) {
			t.Fatalf("sB.Save = %v, want ErrRevoked", err)
		}
		// Session stays dead on subsequent Save/Renew until Destroy.
		if err := sB.Renew(context.Background(), httptest.NewRecorder()); !errors.Is(err, ErrRevoked) {
			t.Fatalf("sB.Renew after dead = %v, want ErrRevoked", err)
		}
		if err := sB.Destroy(context.Background(), httptest.NewRecorder()); err != nil {
			t.Fatalf("sB.Destroy: %v", err)
		}
		if !sB.IsNew() {
			t.Fatal("expected Destroy to reset dead session to new")
		}
	})

	t.Run("RenewVsRenewElectsSingleWinner", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
		mem := newMemoryStore(clk.Now)
		mgr, _ := NewManager(mem, ManagerOptions{Now: clk.Now})
		k := NewKey[string]("k")

		s0, _ := mgr.Load(reqWithCookie(nil))
		k.Set(s0, "init")
		w := httptest.NewRecorder()
		_ = s0.Save(context.Background(), w)
		c := firstCookie(t, w, "__Host-session")

		sA, _ := mgr.Load(reqWithCookie(c))
		sB, _ := mgr.Load(reqWithCookie(c))

		if err := sA.Renew(context.Background(), httptest.NewRecorder()); err != nil {
			t.Fatalf("sA.Renew: %v", err)
		}
		if err := sB.Renew(context.Background(), httptest.NewRecorder()); !errors.Is(err, ErrRevoked) {
			t.Fatalf("sB.Renew = %v, want ErrRevoked", err)
		}

		// Exactly 1 live record must remain in the store (loser cleaned up its unused key).
		mem.mu.Lock()
		n := len(mem.items)
		mem.mu.Unlock()
		if n != 1 {
			t.Fatalf("expected 1 record in store after Renew vs Renew, got %d", n)
		}
	})

	t.Run("DestroyWinsOverRenew", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
		mem := newMemoryStore(clk.Now)
		mgr, _ := NewManager(mem, ManagerOptions{Now: clk.Now})
		k := NewKey[string]("k")

		s0, _ := mgr.Load(reqWithCookie(nil))
		k.Set(s0, "init")
		w := httptest.NewRecorder()
		_ = s0.Save(context.Background(), w)
		c := firstCookie(t, w, "__Host-session")

		sA, _ := mgr.Load(reqWithCookie(c))
		sB, _ := mgr.Load(reqWithCookie(c))

		if err := sA.Destroy(context.Background(), httptest.NewRecorder()); err != nil {
			t.Fatalf("sA.Destroy: %v", err)
		}
		if err := sB.Renew(context.Background(), httptest.NewRecorder()); !errors.Is(err, ErrRevoked) {
			t.Fatalf("sB.Renew after Destroy = %v, want ErrRevoked", err)
		}

		mem.mu.Lock()
		n := len(mem.items)
		mem.mu.Unlock()
		if n != 0 {
			t.Fatalf("expected 0 records in store after Destroy wins over Renew, got %d", n)
		}
	})

	t.Run("RenewFailingOnAddPreservesOldSession", func(t *testing.T) {
		mem := NewMemoryStore()
		hs := &hookStore{base: mem}
		mgr, _ := NewManager(hs, ManagerOptions{})
		k := NewKey[string]("k")

		s0, _ := mgr.Load(reqWithCookie(nil))
		k.Set(s0, "keep")
		w := httptest.NewRecorder()
		_ = s0.Save(context.Background(), w)
		c := firstCookie(t, w, "__Host-session")

		s1, _ := mgr.Load(reqWithCookie(c))
		hs.onAdd = func(context.Context, string, time.Time, []byte) (bool, error) {
			return false, errors.New("boom")
		}
		if err := s1.Renew(context.Background(), httptest.NewRecorder()); err == nil {
			t.Fatal("expected Renew to fail on Add error")
		}
		hs.onAdd = nil

		// Old cookie must still load with its data intact.
		s2, err := mgr.Load(reqWithCookie(c))
		if err != nil {
			t.Fatalf("Load after failed Renew: %v", err)
		}
		if v, ok := k.Get(s2); !ok || v != "keep" {
			t.Fatalf("got %q, %v; want keep, true", v, ok)
		}
	})
}

func TestLoadReturnsStoreError(t *testing.T) {
	mem := NewMemoryStore()
	hs := &hookStore{base: mem}
	mgr, _ := NewManager(hs, ManagerOptions{})
	k := NewKey[string]("k")

	s0, _ := mgr.Load(reqWithCookie(nil))
	k.Set(s0, "v")
	w := httptest.NewRecorder()
	_ = s0.Save(context.Background(), w)
	c := firstCookie(t, w, "__Host-session")

	wantErr := errors.New("store unavailable")
	hs.onGet = func(context.Context, ...string) ([]Item, error) {
		return nil, wantErr
	}
	if _, err := mgr.Load(reqWithCookie(c)); !errors.Is(err, wantErr) {
		t.Fatalf("Load on outage = %v, want %v", err, wantErr)
	}
}
