package session

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCookieManagerValidation(t *testing.T) {
	aead, err := NewRotatingAESGCM(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatalf("NewRotatingAESGCM: %v", err)
	}
	if _, err := NewCookieManager(nil, CookieManagerOptions{}); err == nil {
		t.Fatal("expected error for nil AEAD")
	}
	if _, err := NewCookieManager(aead, CookieManagerOptions{MaxLifetime: -time.Second}); err == nil {
		t.Fatal("expected error for negative MaxLifetime")
	}
	if _, err := NewCookieManager(aead, CookieManagerOptions{IdleTimeout: -time.Second}); err == nil {
		t.Fatal("expected error for negative IdleTimeout")
	}
	if _, err := NewCookieManager(aead, CookieManagerOptions{Cookie: CookieConfig{Name: "__Host-s", Insecure: true}}); err == nil {
		t.Fatal("expected error for __Host- with Insecure: true")
	}
	if _, err := NewCookieManager(aead, CookieManagerOptions{IdleTimeout: time.Hour, Cookie: CookieConfig{Persist: true}}); err == nil {
		t.Fatal("expected error for Persist without MaxLifetime")
	}
}

func TestCookieManagerLifecycleRotationAndCaveats(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
	key1 := bytes.Repeat([]byte{1}, 32)
	key2 := bytes.Repeat([]byte{2}, 32)

	aead1, err := NewRotatingAESGCM(key1)
	if err != nil {
		t.Fatalf("NewRotatingAESGCM key1: %v", err)
	}
	mgr1, err := NewCookieManager(aead1, CookieManagerOptions{
		MaxLifetime: 2 * time.Hour,
		IdleTimeout: 30 * time.Minute,
		Cookie:      CookieConfig{Persist: true},
		Now:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewCookieManager: %v", err)
	}
	userKey := NewKey[string]("cookie.user")
	shortKey := NewKey[string]("cookie.short", KeyMaxAge(5*time.Minute))

	// Save creates encrypted cookie + Cache-Control: no-store.
	s0, err := mgr1.Load(reqWithCookie(nil))
	if err != nil {
		t.Fatalf("Load empty: %v", err)
	}
	userKey.Set(s0, "alice")
	shortKey.Set(s0, "otp")
	w := httptest.NewRecorder()
	if err := s0.Save(context.Background(), w); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", w.Header().Get("Cache-Control"))
	}
	c1 := firstCookie(t, w, "__Host-session")
	if c1 == nil || strings.Contains(c1.Value, "alice") {
		t.Fatalf("unexpected cookie: %+v", c1)
	}

	// Key rotation: manager with (key2, key1) decrypts cookie sealed with key1.
	aead2, err := NewRotatingAESGCM(key2, key1)
	if err != nil {
		t.Fatalf("NewRotatingAESGCM rotated: %v", err)
	}
	mgr2, err := NewCookieManager(aead2, CookieManagerOptions{
		MaxLifetime: 2 * time.Hour,
		IdleTimeout: 30 * time.Minute,
		Cookie:      CookieConfig{Persist: true},
		Now:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewCookieManager rotated: %v", err)
	}

	s1, err := mgr2.Load(reqWithCookie(c1))
	if err != nil {
		t.Fatalf("Load rotated: %v", err)
	}
	if u, ok := userKey.Get(s1); !ok || u != "alice" {
		t.Fatalf("user = %q, %v; want alice, true", u, ok)
	}
	if otp, ok := shortKey.Get(s1); !ok || otp != "otp" {
		t.Fatalf("short = %q, %v; want otp, true", otp, ok)
	}

	// DBSC is unsupported on cookie managers.
	if err := s1.OfferDeviceBinding(httptest.NewRecorder(), reqWithCookie(c1)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("OfferDeviceBinding = %v, want ErrUnsupported", err)
	}

	// Cookie name is bound via AAD: transplanting cookie to another name fails.
	mgrOtherName, _ := NewCookieManager(aead2, CookieManagerOptions{
		Cookie: CookieConfig{Name: "__Host-other"},
		Now:    clk.Now,
	})
	transplanted := &http.Cookie{Name: "__Host-other", Value: c1.Value}
	sTrans, err := mgrOtherName.Load(reqWithCookie(transplanted))
	if err != nil || !sTrans.IsNew() {
		t.Fatalf("transplanted cookie should be rejected, got isNew=%v err=%v", sTrans.IsNew(), err)
	}

	// Save updates cookie (re-encrypts with new key2).
	clk.Advance(10 * time.Minute)
	userKey.Set(s1, "bob")
	w2 := httptest.NewRecorder()
	if err := s1.Save(context.Background(), w2); err != nil {
		t.Fatalf("Save update: %v", err)
	}
	c2 := firstCookie(t, w2, "__Host-session")
	if c2 == nil {
		t.Fatal("expected updated cookie on Save")
	}
	// KeyMaxAge expired after 10m (> 5m).
	s2, _ := mgr2.Load(reqWithCookie(c2))
	if u, ok := userKey.Get(s2); !ok || u != "bob" {
		t.Fatalf("user after Save = %q, %v; want bob, true", u, ok)
	}
	if _, ok := shortKey.Get(s2); ok {
		t.Fatal("expected shortKey expired after KeyMaxAge")
	}

	// 4 KiB size limit returns ErrTooLarge and preserves pending changes.
	bigKey := NewKey[string]("big")
	bigKey.Set(s2, strings.Repeat("a", 5000))
	if err := s2.Save(context.Background(), httptest.NewRecorder()); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized Save = %v, want ErrTooLarge", err)
	}
	bigKey.Delete(s2)

	// Renew with WithFreshLifetime resets CreatedAt.
	clk.Advance(5 * time.Minute)
	wRenew := httptest.NewRecorder()
	if err := s2.Renew(context.Background(), wRenew, WithFreshLifetime()); err != nil {
		t.Fatalf("Renew: %v", err)
	}
	if !s2.CreatedAt().Equal(clk.Now()) {
		t.Fatalf("Renew WithFreshLifetime CreatedAt = %v, want %v", s2.CreatedAt(), clk.Now())
	}

	// IdleTimeout expires cookie if not saved/renewed.
	clk.Advance(31 * time.Minute)
	sIdle, _ := mgr2.Load(reqWithCookie(firstCookie(t, wRenew, "__Host-session")))
	if !sIdle.IsNew() {
		t.Fatal("expected cookie session expired after IdleTimeout")
	}

	// Destroy expires client cookie and resets Session.
	wDel := httptest.NewRecorder()
	if err := s2.Destroy(context.Background(), wDel); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if !s2.IsNew() {
		t.Fatal("expected IsNew() after Destroy")
	}
	dc := firstCookie(t, wDel, "__Host-session")
	if dc == nil || dc.MaxAge != -1 {
		t.Fatalf("expected expired cookie after Destroy, got %+v", dc)
	}
}

func TestCookieManagerWorksWithMiddleware(t *testing.T) {
	aead, _ := NewRotatingAESGCM(bytes.Repeat([]byte{9}, 32))
	mgr, _ := NewCookieManager(aead, CookieManagerOptions{})
	mw, _ := NewMiddleware(mgr, MiddlewareOptions{})
	k := NewKey[string]("mw.cookie")

	var seen string
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := FromContext(r.Context())
		if v, ok := k.Get(sess); ok {
			seen = v
			return
		}
		k.Set(sess, "hello")
		_ = sess.Save(r.Context(), w)
	}))

	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "https://example.com/", nil))
	c := firstCookie(t, rec1, "__Host-session")
	if c == nil {
		t.Fatal("missing cookie")
	}
	h.ServeHTTP(httptest.NewRecorder(), reqWithCookie(c))
	if seen != "hello" {
		t.Fatalf("seen = %q, want hello", seen)
	}
}
