package session

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMiddlewareLoadSaveAndContext(t *testing.T) {
	mgr, err := NewManager(NewMemoryStore(), ManagerOptions{})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mw, err := NewMiddleware(mgr, MiddlewareOptions{})
	if err != nil {
		t.Fatalf("NewMiddleware: %v", err)
	}

	userKey := NewKey[string]("mw.user")
	var gotUser string
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := FromContext(r.Context())
		if mw.FromContext(r.Context()) != sess {
			t.Error("mw.FromContext and FromContext returned different sessions")
		}
		if u, ok := userKey.Get(sess); ok {
			gotUser = u
			w.WriteHeader(http.StatusOK)
			return
		}
		userKey.Set(sess, "bob")
		if err := sess.Save(r.Context(), w); err != nil {
			t.Errorf("Save: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
	}))

	// First request sets cookie.
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "https://example.com/login", nil))
	if rec1.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", rec1.Code)
	}
	c := firstCookie(t, rec1, "__Host-session")
	if c == nil {
		t.Fatal("expected session cookie")
	}

	// Second request reads session via FromContext.
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, reqWithCookie(c))
	if rec2.Code != http.StatusOK || gotUser != "bob" {
		t.Fatalf("second request: code=%d user=%q, want 200 bob", rec2.Code, gotUser)
	}
}

func TestMiddlewareErrorHandlerStopsBeforeNext(t *testing.T) {
	wantErr := errors.New("db down")
	hs := &hookStore{
		base: NewMemoryStore(),
		onGet: func(context.Context, ...string) ([]Item, error) {
			return nil, wantErr
		},
	}
	mgr, _ := NewManager(hs, ManagerOptions{})

	// First create a valid cookie value so Load actually calls store.Get.
	cred, _ := newCredential()
	cookieVal, _ := formatCookieValue(cred, nil)
	c := &http.Cookie{Name: "__Host-session", Value: cookieVal}

	var gotErr error
	nextCalled := false
	mw, _ := NewMiddleware(mgr, MiddlewareOptions{
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			gotErr = err
			w.WriteHeader(http.StatusServiceUnavailable)
		},
	})

	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, reqWithCookie(c))
	if nextCalled {
		t.Fatal("next should not be called on store outage")
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if !errors.Is(gotErr, wantErr) {
		t.Fatalf("ErrorHandler err = %v, want %v", gotErr, wantErr)
	}
}

func TestMultipleMiddlewaresContextSelection(t *testing.T) {
	mgr1, _ := NewManager(NewMemoryStore(), ManagerOptions{Cookie: CookieConfig{Name: "__Host-s1"}})
	mgr2, _ := NewManager(NewMemoryStore(), ManagerOptions{Cookie: CookieConfig{Name: "__Host-s2"}})
	mw1, _ := NewMiddleware(mgr1, MiddlewareOptions{})
	mw2, _ := NewMiddleware(mgr2, MiddlewareOptions{})

	h := mw1.Wrap(mw2.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s1 := mw1.FromContext(r.Context())
		s2 := mw2.FromContext(r.Context())
		inner := FromContext(r.Context())
		if s1 == s2 {
			t.Error("expected distinct sessions for mw1 and mw2")
		}
		if inner != s2 {
			t.Error("FromContext should return innermost middleware's session")
		}
	})))

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://example.com/", nil))
}

func TestFromContextPanicsWhenUnwrapped(t *testing.T) {
	mgr, _ := NewManager(NewMemoryStore(), ManagerOptions{})
	mw, _ := NewMiddleware(mgr, MiddlewareOptions{})

	func() {
		defer func() {
			if recover() == nil {
				t.Error("FromContext should panic on unwrapped context")
			}
		}()
		_ = FromContext(context.Background())
	}()

	func() {
		defer func() {
			if recover() == nil {
				t.Error("mw.FromContext should panic on unwrapped context")
			}
		}()
		_ = mw.FromContext(context.Background())
	}()
}
