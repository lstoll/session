package session

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lds.li/session/internal/dbscproof"
)

func newTestECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return k
}

func pad32Bytes(b []byte) []byte {
	if len(b) >= 32 {
		return b
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func signDBSCProof(t *testing.T, key *ecdsa.PrivateKey, challenge string, includeJWK bool) string {
	t.Helper()
	hdr := map[string]any{
		"typ": dbscproof.Type,
		"alg": "ES256",
	}
	if includeJWK {
		pubBytes, err := key.PublicKey.Bytes()
		if err != nil {
			t.Fatalf("PublicKey.Bytes: %v", err)
		}
		hdr["jwk"] = map[string]string{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(pubBytes[1:33]),
			"y":   base64.RawURLEncoding.EncodeToString(pubBytes[33:65]),
		}
	}
	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		t.Fatalf("Marshal hdr: %v", err)
	}
	claimsBytes, err := json.Marshal(map[string]any{"jti": challenge})
	if err != nil {
		t.Fatalf("Marshal claims: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(claimsBytes)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := append(pad32Bytes(r.Bytes()), pad32Bytes(s.Bytes())...)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func extractChallengeFromRegHeader(t *testing.T, hdr string) string {
	t.Helper()
	_, rest, ok := strings.Cut(hdr, `challenge="`)
	if !ok {
		t.Fatalf("missing challenge in Secure-Session-Registration: %q", hdr)
	}
	ch, _, ok := strings.Cut(rest, `"`)
	if !ok {
		t.Fatalf("unterminated challenge in %q", hdr)
	}
	return ch
}

func extractChallengeFromRefreshHeader(t *testing.T, hdr string) (challenge, id string) {
	t.Helper()
	ch, ok := parseSFString(hdr)
	if !ok {
		t.Fatalf("invalid Secure-Session-Challenge: %q", hdr)
	}
	_, rest, ok := strings.Cut(hdr, `;id=`)
	if !ok {
		t.Fatalf("missing id param in Secure-Session-Challenge: %q", hdr)
	}
	id, ok = parseSFString(rest)
	if !ok {
		t.Fatalf("invalid id param in %q", hdr)
	}
	return ch, id
}

func reqWithCookies(method, target string, cookies ...*http.Cookie) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	for _, c := range cookies {
		if c != nil {
			r.AddCookie(c)
		}
	}
	return r
}

func newTestDBSCManager(t *testing.T, store Store, clk *fakeClock) (*Manager, Authenticator) {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	auth, err := NewHMACSHA256Authenticator(key)
	if err != nil {
		t.Fatalf("NewHMACSHA256Authenticator: %v", err)
	}
	mgr, err := NewManager(store, ManagerOptions{
		MaxLifetime:     4 * time.Hour,
		IdleTimeout:     1 * time.Hour,
		IDAuthenticator: auth, // intentionally shared to test domain separation
		Now:             clk.Now,
		DBSC: &DBSCOptions{
			GrantAuthenticator: auth,
			RefreshInterval:    10 * time.Minute,
			Origin:             "https://example.com",
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr, auth
}

func TestDBSCValidation(t *testing.T) {
	store := NewMemoryStore()
	auth, _ := NewHMACSHA256Authenticator(make([]byte, 32))

	cases := []struct {
		name string
		opts ManagerOptions
	}{
		{"missing auth", ManagerOptions{DBSC: &DBSCOptions{RefreshInterval: time.Minute, Origin: "https://example.com"}}},
		{"zero interval", ManagerOptions{DBSC: &DBSCOptions{GrantAuthenticator: auth, Origin: "https://example.com"}}},
		{"interval >= MaxLifetime", ManagerOptions{MaxLifetime: time.Minute, DBSC: &DBSCOptions{GrantAuthenticator: auth, RefreshInterval: time.Minute, Origin: "https://example.com"}}},
		{"interval >= IdleTimeout", ManagerOptions{MaxLifetime: time.Hour, IdleTimeout: time.Minute, DBSC: &DBSCOptions{GrantAuthenticator: auth, RefreshInterval: time.Minute, Origin: "https://example.com"}}},
		{"http origin", ManagerOptions{DBSC: &DBSCOptions{GrantAuthenticator: auth, RefreshInterval: time.Minute, Origin: "http://example.com"}}},
		{"origin with path", ManagerOptions{DBSC: &DBSCOptions{GrantAuthenticator: auth, RefreshInterval: time.Minute, Origin: "https://example.com/app"}}},
		{"same paths", ManagerOptions{DBSC: &DBSCOptions{GrantAuthenticator: auth, RefreshInterval: time.Minute, Origin: "https://example.com", RegistrationPath: "/same", RefreshPath: "/same"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewManager(store, tc.opts); err == nil {
				t.Fatalf("expected NewManager error for %s", tc.name)
			}
		})
	}
}

func TestDBSCFullFlowAndMissingProofBehavior(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
	mem := newMemoryStore(clk.Now)
	mgr, _ := newTestDBSCManager(t, mem, clk)
	mw, _ := NewMiddleware(mgr, MiddlewareOptions{})
	userKey := NewKey[string]("auth.user")

	// 1. Login creates session and emits Secure-Session-Registration header.
	s0, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/login"))
	userKey.Set(s0, "alice")
	w := httptest.NewRecorder()
	if err := s0.Renew(context.Background(), w); err != nil {
		t.Fatalf("Renew: %v", err)
	}
	sessCookie := firstCookie(t, w, "__Host-session")
	if sessCookie == nil {
		t.Fatal("missing session cookie")
	}
	regHdr := w.Header().Get("Secure-Session-Registration")
	if regHdr == "" {
		t.Fatal("expected Secure-Session-Registration header on unbound Renew")
	}
	regChallenge := extractChallengeFromRegHeader(t, regHdr)

	// 2. Register device via Middleware-routed /dbsc/register.
	devKey := newTestECKey(t)
	regProof := signDBSCProof(t, devKey, regChallenge, true)
	regReq := reqWithCookies(http.MethodPost, "https://example.com/dbsc/register", sessCookie)
	regReq.Header.Set("Secure-Session-Response", regProof)
	regRec := httptest.NewRecorder()
	mw.Wrap(http.NotFoundHandler()).ServeHTTP(regRec, regReq)
	if regRec.Code != http.StatusOK {
		t.Fatalf("register status = %d, body = %s", regRec.Code, regRec.Body.String())
	}
	boundCookie := firstCookie(t, regRec, "__Host-session-bound")
	if boundCookie == nil {
		t.Fatal("missing bound cookie from registration")
	}
	var instructions struct {
		SessionID  string `json:"session_identifier"`
		RefreshURL string `json:"refresh_url"`
	}
	if err := json.Unmarshal(regRec.Body.Bytes(), &instructions); err != nil {
		t.Fatalf("unmarshal instructions: %v", err)
	}
	if instructions.SessionID == "" || instructions.RefreshURL != "/dbsc/refresh" {
		t.Fatalf("unexpected instructions: %+v", instructions)
	}

	// 3. Request with session + valid bound cookie succeeds with DeviceBound() == true.
	sBound, err := mgr.Load(reqWithCookies(http.MethodGet, "https://example.com/", sessCookie, boundCookie))
	if err != nil {
		t.Fatalf("Load bound: %v", err)
	}
	if !sBound.DeviceBound() {
		t.Fatal("expected DeviceBound() == true")
	}
	if u, ok := userKey.Get(sBound); !ok || u != "alice" {
		t.Fatalf("got user %q, %v; want alice, true", u, ok)
	}

	// 4. Request with session cookie ONLY (missing bound cookie):
	//    Load returns anonymous session, DeviceBound() == false, Save returns ErrDeviceBindingRequired.
	sMissing, err := mgr.Load(reqWithCookies(http.MethodGet, "https://example.com/bg", sessCookie))
	if err != nil {
		t.Fatalf("Load missing bound: %v", err)
	}
	if !sMissing.IsNew() || sMissing.DeviceBound() {
		t.Fatalf("expected anonymous unbound session, got isNew=%v bound=%v", sMissing.IsNew(), sMissing.DeviceBound())
	}
	if _, ok := userKey.Get(sMissing); ok {
		t.Fatal("missing bound cookie must not expose user data")
	}
	userKey.Set(sMissing, "bg-write")
	bgRec := httptest.NewRecorder()
	if err := sMissing.Save(context.Background(), bgRec); !errors.Is(err, ErrDeviceBindingRequired) {
		t.Fatalf("Save on missing-proof session = %v, want ErrDeviceBindingRequired", err)
	}
	if firstCookie(t, bgRec, "__Host-session") != nil {
		t.Fatal("failed Save must not overwrite __Host-session cookie")
	}

	// 5. Middleware OnUnboundRequest hook intercepts missing proof.
	unboundHookCalled := false
	mwStrict, _ := NewMiddleware(mgr, MiddlewareOptions{
		OnUnboundRequest: func(w http.ResponseWriter, _ *http.Request) {
			unboundHookCalled = true
			w.WriteHeader(http.StatusUnauthorized)
		},
	})
	strictRec := httptest.NewRecorder()
	mwStrict.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next should not run when OnUnboundRequest is set")
	})).ServeHTTP(strictRec, reqWithCookies(http.MethodGet, "https://example.com/api", sessCookie))
	if !unboundHookCalled || strictRec.Code != http.StatusUnauthorized {
		t.Fatalf("OnUnboundRequest: called=%v code=%d", unboundHookCalled, strictRec.Code)
	}

	// 6. Bound cookie expires -> refresh endpoint challenges -> proof succeeds -> new bound cookie works.
	clk.Advance(11 * time.Minute)
	sExpiredBound, _ := mgr.Load(reqWithCookies(http.MethodGet, "https://example.com/", sessCookie, boundCookie))
	if sExpiredBound.DeviceBound() || !sExpiredBound.IsNew() {
		t.Fatal("expired bound cookie should not authenticate")
	}

	// Initial refresh probe without proof -> 403 + Secure-Session-Challenge.
	probeReq := reqWithCookies(http.MethodPost, "https://example.com/dbsc/refresh", sessCookie)
	probeReq.Header.Set("Sec-Secure-Session-Id", instructions.SessionID)
	probeRec := httptest.NewRecorder()
	mgr.DBSCHandler().ServeHTTP(probeRec, probeReq)
	if probeRec.Code != http.StatusForbidden {
		t.Fatalf("refresh probe status = %d, want 403", probeRec.Code)
	}
	refChallenge, refID := extractChallengeFromRefreshHeader(t, probeRec.Header().Get("Secure-Session-Challenge"))
	if refID != instructions.SessionID {
		t.Fatalf("challenge id = %q, want %q", refID, instructions.SessionID)
	}

	// Submit signed refresh proof -> 200 + fresh bound cookie.
	refProof := signDBSCProof(t, devKey, refChallenge, false)
	refReq := reqWithCookies(http.MethodPost, "https://example.com/dbsc/refresh", sessCookie)
	refReq.Header.Set("Sec-Secure-Session-Id", instructions.SessionID)
	refReq.Header.Set("Secure-Session-Response", refProof)
	refRec := httptest.NewRecorder()
	mgr.DBSCHandler().ServeHTTP(refRec, refReq)
	if refRec.Code != http.StatusOK {
		t.Fatalf("refresh proof status = %d, body = %s", refRec.Code, refRec.Body.String())
	}
	boundCookie2 := firstCookie(t, refRec, "__Host-session-bound")
	if boundCookie2 == nil {
		t.Fatal("missing refreshed bound cookie")
	}

	// Refreshed bound cookie restores access.
	sRefreshed, err := mgr.Load(reqWithCookies(http.MethodGet, "https://example.com/", sessCookie, boundCookie2))
	if err != nil || !sRefreshed.DeviceBound() {
		t.Fatalf("Load after refresh: bound=%v err=%v", sRefreshed.DeviceBound(), err)
	}

	// 7. Renew on missing-proof session recovers the user (replaces cookie).
	sRecover, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/login", sessCookie))
	recRecover := httptest.NewRecorder()
	if err := sRecover.Renew(context.Background(), recRecover); err != nil {
		t.Fatalf("Renew recovery failed: %v", err)
	}
	if firstCookie(t, recRecover, "__Host-session") == nil {
		t.Fatal("expected Renew recovery to set a new session cookie")
	}
}

func TestDBSCRenewKeepsBindingWithoutExtendingBoundCookie(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
	mem := newMemoryStore(clk.Now)
	mgr, _ := newTestDBSCManager(t, mem, clk)
	userKey := NewKey[string]("auth.user")

	// Create + register bound session.
	s0, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/login"))
	userKey.Set(s0, "alice")
	w := httptest.NewRecorder()
	_ = s0.Renew(context.Background(), w)
	sessCookie := firstCookie(t, w, "__Host-session")
	regChallenge := extractChallengeFromRegHeader(t, w.Header().Get("Secure-Session-Registration"))

	devKey := newTestECKey(t)
	regReq := reqWithCookies(http.MethodPost, "https://example.com/dbsc/register", sessCookie)
	regReq.Header.Set("Secure-Session-Response", signDBSCProof(t, devKey, regChallenge, true))
	regRec := httptest.NewRecorder()
	mgr.DBSCHandler().ServeHTTP(regRec, regReq)
	boundCookie := firstCookie(t, regRec, "__Host-session-bound")

	// Advance 8m (2m left on 10m RefreshInterval) and Renew.
	clk.Advance(8 * time.Minute)
	s1, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/stepup", sessCookie, boundCookie))
	wRenew := httptest.NewRecorder()
	if err := s1.Renew(context.Background(), wRenew); err != nil {
		t.Fatalf("Renew: %v", err)
	}
	if firstCookie(t, wRenew, "__Host-session-bound") != nil {
		t.Fatal("Renew must NOT reissue or extend the bound cookie")
	}
	sessCookie2 := firstCookie(t, wRenew, "__Host-session")

	// Immediately after Renew, new session cookie + existing bound cookie works.
	s2, _ := mgr.Load(reqWithCookies(http.MethodGet, "https://example.com/", sessCookie2, boundCookie))
	if !s2.DeviceBound() {
		t.Fatal("expected renewed session to preserve DBSC binding")
	}

	// Advance 3m (now 11m since registration, only 3m since Renew) -> bound cookie MUST be expired.
	clk.Advance(3 * time.Minute)
	s3, _ := mgr.Load(reqWithCookies(http.MethodGet, "https://example.com/", sessCookie2, boundCookie))
	if s3.DeviceBound() || !s3.IsNew() {
		t.Fatal("Renew must not have extended bound cookie lifetime")
	}
}

func TestDBSCConcurrencyInterleavings(t *testing.T) {
	t.Run("StaleSaveCannotUnbindSession", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
		mem := newMemoryStore(clk.Now)
		mgr, _ := newTestDBSCManager(t, mem, clk)
		k := NewKey[string]("k")

		s0, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/"))
		k.Set(s0, "v1")
		w := httptest.NewRecorder()
		_ = s0.Save(context.Background(), w)
		sessCookie := firstCookie(t, w, "__Host-session")
		regChallenge := extractChallengeFromRegHeader(t, w.Header().Get("Secure-Session-Registration"))

		// Load session BEFORE registration completes.
		staleSess, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/", sessCookie))

		// Complete registration.
		devKey := newTestECKey(t)
		regReq := reqWithCookies(http.MethodPost, "https://example.com/dbsc/register", sessCookie)
		regReq.Header.Set("Secure-Session-Response", signDBSCProof(t, devKey, regChallenge, true))
		regRec := httptest.NewRecorder()
		mgr.DBSCHandler().ServeHTTP(regRec, regReq)
		if regRec.Code != http.StatusOK {
			t.Fatalf("register status = %d", regRec.Code)
		}

		// Stale session saves -> must NOT unbind the session!
		k.Set(staleSess, "v2")
		if err := staleSess.Save(context.Background(), httptest.NewRecorder()); err != nil {
			t.Fatalf("stale Save: %v", err)
		}

		// Without bound cookie, session must still be treated as bound (missing proof).
		check, _ := mgr.Load(reqWithCookies(http.MethodGet, "https://example.com/", sessCookie))
		if !check.IsNew() || check.DeviceBound() {
			t.Fatal("stale Save downgraded/unbound the session!")
		}
	})

	t.Run("LosingDestroyDoesNotStripBindingFromRenewedSession", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
		mem := newMemoryStore(clk.Now)
		mgr, _ := newTestDBSCManager(t, mem, clk)
		k := NewKey[string]("k")

		s0, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/"))
		k.Set(s0, "v1")
		w := httptest.NewRecorder()
		_ = s0.Save(context.Background(), w)
		sessCookie := firstCookie(t, w, "__Host-session")
		regChallenge := extractChallengeFromRegHeader(t, w.Header().Get("Secure-Session-Registration"))

		devKey := newTestECKey(t)
		regReq := reqWithCookies(http.MethodPost, "https://example.com/dbsc/register", sessCookie)
		regReq.Header.Set("Secure-Session-Response", signDBSCProof(t, devKey, regChallenge, true))
		regRec := httptest.NewRecorder()
		mgr.DBSCHandler().ServeHTTP(regRec, regReq)
		boundCookie := firstCookie(t, regRec, "__Host-session-bound")

		// Two concurrent requests load the bound session.
		sRenew, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/", sessCookie, boundCookie))
		sDestroy, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/", sessCookie, boundCookie))

		// Renew wins first.
		wRenew := httptest.NewRecorder()
		if err := sRenew.Renew(context.Background(), wRenew); err != nil {
			t.Fatalf("Renew: %v", err)
		}
		sessCookie2 := firstCookie(t, wRenew, "__Host-session")

		// Losing Destroy runs afterwards -> must NOT delete bindKey!
		if err := sDestroy.Destroy(context.Background(), httptest.NewRecorder()); err != nil {
			t.Fatalf("Destroy: %v", err)
		}

		// Renewed session must still be bound!
		check, _ := mgr.Load(reqWithCookies(http.MethodGet, "https://example.com/", sessCookie2, boundCookie))
		if !check.DeviceBound() {
			t.Fatal("losing Destroy stripped DBSC binding from renewed session!")
		}
	})

	t.Run("TwoRegistrationsRacing", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
		mem := newMemoryStore(clk.Now)
		mgr, _ := newTestDBSCManager(t, mem, clk)
		k := NewKey[string]("k")

		s0, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/"))
		k.Set(s0, "v1")
		w := httptest.NewRecorder()
		_ = s0.Save(context.Background(), w)
		sessCookie := firstCookie(t, w, "__Host-session")
		regChallenge := extractChallengeFromRegHeader(t, w.Header().Get("Secure-Session-Registration"))

		key1 := newTestECKey(t)
		key2 := newTestECKey(t)

		// First registration succeeds.
		r1 := reqWithCookies(http.MethodPost, "https://example.com/dbsc/register", sessCookie)
		r1.Header.Set("Secure-Session-Response", signDBSCProof(t, key1, regChallenge, true))
		rec1 := httptest.NewRecorder()
		mgr.DBSCHandler().ServeHTTP(rec1, r1)
		if rec1.Code != http.StatusOK {
			t.Fatalf("first register status = %d", rec1.Code)
		}

		// Replay with same key succeeds with same instructions.
		r1Again := reqWithCookies(http.MethodPost, "https://example.com/dbsc/register", sessCookie)
		r1Again.Header.Set("Secure-Session-Response", signDBSCProof(t, key1, regChallenge, true))
		rec1Again := httptest.NewRecorder()
		mgr.DBSCHandler().ServeHTTP(rec1Again, r1Again)
		if rec1Again.Code != http.StatusOK {
			t.Fatalf("same-key re-register status = %d", rec1Again.Code)
		}

		// Second registration with different key is rejected with 409 Conflict.
		r2 := reqWithCookies(http.MethodPost, "https://example.com/dbsc/register", sessCookie)
		r2.Header.Set("Secure-Session-Response", signDBSCProof(t, key2, regChallenge, true))
		rec2 := httptest.NewRecorder()
		mgr.DBSCHandler().ServeHTTP(rec2, r2)
		if rec2.Code != http.StatusConflict {
			t.Fatalf("different-key register status = %d, want 409", rec2.Code)
		}
	})

	t.Run("IdleTouchFailureOnBindingSkipsRecordTouch", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
		mem := newMemoryStore(clk.Now)
		hs := &hookStore{base: mem}
		mgr, _ := newTestDBSCManager(t, hs, clk)
		k := NewKey[string]("k")

		s0, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/"))
		k.Set(s0, "v1")
		w := httptest.NewRecorder()
		_ = s0.Save(context.Background(), w)
		sessCookie := firstCookie(t, w, "__Host-session")
		regChallenge := extractChallengeFromRegHeader(t, w.Header().Get("Secure-Session-Registration"))

		devKey := newTestECKey(t)
		regReq := reqWithCookies(http.MethodPost, "https://example.com/dbsc/register", sessCookie)
		regReq.Header.Set("Secure-Session-Response", signDBSCProof(t, devKey, regChallenge, true))
		regRec := httptest.NewRecorder()
		mgr.DBSCHandler().ServeHTTP(regRec, regReq)

		// Advance 20m (> 15m idle touch threshold) and refresh bound cookie.
		clk.Advance(20 * time.Minute)
		var instr struct{ SessionID string `json:"session_identifier"` }
		_ = json.Unmarshal(regRec.Body.Bytes(), &instr)
		probeReq := reqWithCookies(http.MethodPost, "https://example.com/dbsc/refresh", sessCookie)
		probeRec := httptest.NewRecorder()
		mgr.DBSCHandler().ServeHTTP(probeRec, probeReq)
		refCh, _ := extractChallengeFromRefreshHeader(t, probeRec.Header().Get("Secure-Session-Challenge"))
		refReq := reqWithCookies(http.MethodPost, "https://example.com/dbsc/refresh", sessCookie)
		refReq.Header.Set("Secure-Session-Response", signDBSCProof(t, devKey, refCh, false))
		refRec := httptest.NewRecorder()
		mgr.DBSCHandler().ServeHTTP(refRec, refReq)
		boundCookie := firstCookie(t, refRec, "__Host-session-bound")

		// Fail Touch on bind key; verify rec key is NOT touched.
		var touchedKeys []string
		hs.onTouch = func(ctx context.Context, key string, exp time.Time) (bool, error) {
			touchedKeys = append(touchedKeys, key)
			if strings.HasSuffix(key, ":bind") {
				return false, errors.New("bind touch failed")
			}
			return mem.Touch(ctx, key, exp)
		}
		if _, err := mgr.Load(reqWithCookies(http.MethodGet, "https://example.com/", sessCookie, boundCookie)); err != nil {
			t.Fatalf("Load: %v", err)
		}
		if len(touchedKeys) != 1 || !strings.HasSuffix(touchedKeys[0], ":bind") {
			t.Fatalf("expected only bind key to be attempted on Touch failure, got %v", touchedKeys)
		}
	})
}

func TestOfferDeviceBindingAndCrossSiteSuppression(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
	mem := newMemoryStore(clk.Now)
	mgrNoDBSC, _ := NewManager(mem, ManagerOptions{Now: clk.Now})
	sNoDBSC, _ := mgrNoDBSC.Load(reqWithCookies(http.MethodGet, "https://example.com/"))
	if err := sNoDBSC.OfferDeviceBinding(httptest.NewRecorder(), reqWithCookies(http.MethodGet, "https://example.com/")); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("OfferDeviceBinding without DBSC = %v, want ErrUnsupported", err)
	}

	mgr, _ := newTestDBSCManager(t, mem, clk)
	k := NewKey[string]("k")

	// Cross-site Save suppresses offer.
	crossReq := reqWithCookies(http.MethodPost, "https://example.com/cb")
	crossReq.Header.Set("Sec-Fetch-Site", "cross-site")
	s1, _ := mgr.Load(crossReq)
	k.Set(s1, "v")
	wCross := httptest.NewRecorder()
	_ = s1.Save(context.Background(), wCross)
	if wCross.Header().Get("Secure-Session-Registration") != "" {
		t.Fatal("cross-site request should not receive Secure-Session-Registration")
	}

	// Same-origin non-saving response can call OfferDeviceBinding explicitly.
	sameReq := reqWithCookies(http.MethodGet, "https://example.com/", firstCookie(t, wCross, "__Host-session"))
	sameReq.Header.Set("Sec-Fetch-Site", "same-origin")
	s2, _ := mgr.Load(sameReq)
	wOffer := httptest.NewRecorder()
	if err := s2.OfferDeviceBinding(wOffer, sameReq); err != nil {
		t.Fatalf("OfferDeviceBinding: %v", err)
	}
	if wOffer.Header().Get("Secure-Session-Registration") == "" {
		t.Fatal("expected Secure-Session-Registration header from OfferDeviceBinding")
	}
}

func TestDBSCBindingExpiryDoesNotLagBehindSaveOrRenew(t *testing.T) {
	t.Run("IdleOnlySaveExtendsBinding", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
		mem := newMemoryStore(clk.Now)
		auth, _ := NewHMACSHA256Authenticator(make([]byte, 32))
		mgr, err := NewManager(mem, ManagerOptions{
			// IdleTimeout only, no MaxLifetime (the passidp configuration).
			IdleTimeout: 1 * time.Hour,
			Now:         clk.Now,
			DBSC: &DBSCOptions{
				GrantAuthenticator: auth,
				RefreshInterval:    10 * time.Minute,
				Origin:             "https://example.com",
			},
		})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		k := NewKey[int]("n")

		// Create and register session.
		s0, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/login"))
		k.Set(s0, 1)
		w := httptest.NewRecorder()
		if err := s0.Save(context.Background(), w); err != nil {
			t.Fatalf("Save: %v", err)
		}
		sessCookie := firstCookie(t, w, "__Host-session")
		regChallenge := extractChallengeFromRegHeader(t, w.Header().Get("Secure-Session-Registration"))

		devKey := newTestECKey(t)
		regReq := reqWithCookies(http.MethodPost, "https://example.com/dbsc/register", sessCookie)
		regReq.Header.Set("Secure-Session-Response", signDBSCProof(t, devKey, regChallenge, true))
		regRec := httptest.NewRecorder()
		mgr.DBSCHandler().ServeHTTP(regRec, regReq)
		boundCookie := firstCookie(t, regRec, "__Host-session-bound")

		// Advance 5m (< IdleTimeout/4 = 15m, so Load won't Touch), then Save!
		// Before the fix, Save extended recKey to T+65m while bindKey stayed at T+60m.
		clk.Advance(5 * time.Minute)
		s1, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/act", sessCookie, boundCookie))
		if !s1.DeviceBound() {
			t.Fatal("expected bound session")
		}
		k.Set(s1, 2)
		if err := s1.Save(context.Background(), httptest.NewRecorder()); err != nil {
			t.Fatalf("Save 2: %v", err)
		}

		// Jump to T+62m (past original T+60m binding expiry, before T+65m record expiry).
		// Session must STILL be bound and reject a request without a valid bound cookie!
		clk.Advance(57 * time.Minute)
		stolen, err := mgr.Load(reqWithCookies(http.MethodGet, "https://example.com/", sessCookie))
		if err != nil {
			t.Fatalf("Load stolen: %v", err)
		}
		if !stolen.IsNew() || stolen.DeviceBound() {
			t.Fatalf("binding expired before session! got isNew=%v bound=%v", stolen.IsNew(), stolen.DeviceBound())
		}
		if _, ok := k.Get(stolen); ok {
			t.Fatal("stolen cookie without bound proof accessed session data")
		}
	})

	t.Run("RenewWithFreshLifetimeExtendsBinding", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
		mem := newMemoryStore(clk.Now)
		auth, _ := NewHMACSHA256Authenticator(make([]byte, 32))
		mgr, err := NewManager(mem, ManagerOptions{
			MaxLifetime: 1 * time.Hour,
			Now:         clk.Now,
			DBSC: &DBSCOptions{
				GrantAuthenticator: auth,
				RefreshInterval:    10 * time.Minute,
				Origin:             "https://example.com",
			},
		})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		k := NewKey[string]("u")

		s0, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/login"))
		k.Set(s0, "alice")
		w := httptest.NewRecorder()
		_ = s0.Save(context.Background(), w)
		sessCookie := firstCookie(t, w, "__Host-session")
		regChallenge := extractChallengeFromRegHeader(t, w.Header().Get("Secure-Session-Registration"))

		devKey := newTestECKey(t)
		regReq := reqWithCookies(http.MethodPost, "https://example.com/dbsc/register", sessCookie)
		regReq.Header.Set("Secure-Session-Response", signDBSCProof(t, devKey, regChallenge, true))
		regRec := httptest.NewRecorder()
		mgr.DBSCHandler().ServeHTTP(regRec, regReq)
		boundCookie := firstCookie(t, regRec, "__Host-session-bound")

		// At T+5m, Renew(WithFreshLifetime()) extends session to T+65m; bindKey must also extend to T+65m.
		clk.Advance(5 * time.Minute)
		s1, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/renew", sessCookie, boundCookie))
		wRenew := httptest.NewRecorder()
		if err := s1.Renew(context.Background(), wRenew, WithFreshLifetime()); err != nil {
			t.Fatalf("Renew WithFreshLifetime: %v", err)
		}
		sessCookie2 := firstCookie(t, wRenew, "__Host-session")

		// At T+62m (past original T+60m expiry), cookie without proof must still be rejected.
		clk.Advance(57 * time.Minute)
		stolen, _ := mgr.Load(reqWithCookies(http.MethodGet, "https://example.com/", sessCookie2))
		if !stolen.IsNew() || stolen.DeviceBound() {
			t.Fatal("binding expired before renewed session!")
		}
	})

	t.Run("MissingBindingFailsClosedAndRevokesSave", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
		mem := newMemoryStore(clk.Now)
		mgr, _ := newTestDBSCManager(t, mem, clk)
		k := NewKey[string]("u")

		s0, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/login"))
		k.Set(s0, "alice")
		w := httptest.NewRecorder()
		_ = s0.Save(context.Background(), w)
		sessCookie := firstCookie(t, w, "__Host-session")
		regChallenge := extractChallengeFromRegHeader(t, w.Header().Get("Secure-Session-Registration"))

		devKey := newTestECKey(t)
		regReq := reqWithCookies(http.MethodPost, "https://example.com/dbsc/register", sessCookie)
		regReq.Header.Set("Secure-Session-Response", signDBSCProof(t, devKey, regChallenge, true))
		regRec := httptest.NewRecorder()
		mgr.DBSCHandler().ServeHTTP(regRec, regReq)
		boundCookie := firstCookie(t, regRec, "__Host-session-bound")

		// Perform a Save while bound so rec.bound == true is persisted.
		s1, _ := mgr.Load(reqWithCookies(http.MethodPost, "https://example.com/", sessCookie, boundCookie))
		k.Set(s1, "alice2")
		if err := s1.Save(context.Background(), httptest.NewRecorder()); err != nil {
			t.Fatalf("Save: %v", err)
		}

		// Simulate out-of-band binding loss (e.g. misconfigured evicting store).
		_, _ = mem.Delete(context.Background(), s1.cred.bindKey())

		// Save on already-loaded bound session must fail with ErrRevoked.
		k.Set(s1, "alice3")
		if err := s1.Save(context.Background(), httptest.NewRecorder()); !errors.Is(err, ErrRevoked) {
			t.Fatalf("Save with missing binding = %v, want ErrRevoked", err)
		}

		// Subsequent Load must fail closed (never downgrade to unbound).
		s2, err := mgr.Load(reqWithCookies(http.MethodGet, "https://example.com/", sessCookie))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if !s2.IsNew() || s2.DeviceBound() {
			t.Fatal("session with rec.bound==true and missing bindKey downgraded to unbound!")
		}
	})
}
