package e2e

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"lds.li/session"
)

var userKey = session.NewKey[string]("e2e.user")

const (
	testDBSCBoundCookieName = "__Host-session-id-bound"
	chromeDBSCFeatures      = "DeviceBoundSessions,UseUnexportableKeyServiceInBrowserProcess,EnableBoundSessionCredentialsSoftwareKeysForManualTesting,DeviceBoundSessions:RefreshQuota/false/RequireOriginTrialTokens/false,DeviceBoundSessionsFederatedRegistration,DeviceBoundSessionsDevTools"
)

func chromeDBSCAllocatorOptions(userDataDir, spkiAllowlist string) []chromedp.ExecAllocatorOption {
	co := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("enable-features", chromeDBSCFeatures),
		chromedp.Flag("ignore-certificate-errors", true),
		chromedp.Flag("allow-insecure-localhost", true),
	)
	if spkiAllowlist != "" {
		// Chrome 152+ ignores DBSC headers unless cert verification actually succeeds.
		co = append(co, chromedp.Flag("ignore-certificate-errors-spki-list", spkiAllowlist))
	}
	if userDataDir != "" {
		co = append(co, chromedp.Flag("user-data-dir", userDataDir))
	}
	if path := os.Getenv("CHROME_PATH"); path != "" {
		co = append(co, chromedp.ExecPath(path))
	} else if runtime.GOOS == "darwin" {
		co = append(co, chromedp.ExecPath("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"))
	}
	if os.Getenv("E2E_HEADED") == "1" {
		co = append(co, chromedp.Flag("headless", false))
	} else {
		co = append(co, chromedp.Flag("headless", "new"))
	}
	if os.Getenv("CHROME_NO_SANDBOX") == "1" {
		co = append(co, chromedp.Flag("no-sandbox", true))
	}
	return co
}

func TestDBSC_E2E(t *testing.T) {
	if os.Getenv("CHROME_PATH") == "" && runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("DBSC e2e needs Google Chrome on macOS or Windows (set CHROME_PATH to override)")
	}

	baseURL := os.Getenv("DBSC_TEST_URL")
	var spkiAllowlist string
	if baseURL == "" {
		baseURL, spkiAllowlist = startDBSCTestServer(t)
	} else {
		t.Logf("using external DBSC test server at %s", baseURL)
	}

	runDBSCChromeFlow(t, baseURL, spkiAllowlist)
}

func startDBSCTestServer(t *testing.T) (string, string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	baseURL := "https://127.0.0.1:" + port

	mw := newDBSCTestMiddleware(t, baseURL)

	mux := http.NewServeMux()

	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		sess := session.FromContext(r.Context())
		userKey.Set(sess, "alice")
		if err := sess.Save(r.Context(), w); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("logged in"))
	})

	mux.HandleFunc("/protected", func(w http.ResponseWriter, r *http.Request) {
		sess := session.FromContext(r.Context())
		u, ok := userKey.Get(sess)
		if !ok || u != "alice" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte("protected content")); err != nil {
			t.Errorf("write protected body: %v", err)
		}
	})
	mux.HandleFunc("/bound", func(w http.ResponseWriter, r *http.Request) {
		sess := session.FromContext(r.Context())
		if sess.DeviceBound() {
			w.Write([]byte("bound"))
			return
		}
		w.Write([]byte("unbound"))
	})
	mux.HandleFunc("/expire-bound-cookie", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{
			Name:     testDBSCBoundCookieName,
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Expires:  time.Unix(1, 0),
			MaxAge:   -1,
		})
		http.Redirect(w, r, "/protected", http.StatusTemporaryRedirect)
	})

	ts := httptest.NewUnstartedServer(mw.Wrap(mux))
	ts.Listener = ln
	ts.StartTLS()
	t.Cleanup(ts.Close)
	t.Logf("test server at %s", baseURL)

	client := ts.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	preflightResp, err := client.Get(baseURL + "/login")
	if err != nil {
		t.Fatalf("preflight get: %v", err)
	}
	preflightResp.Body.Close()
	t.Logf("preflight login %d reg=%q cookie=%q", preflightResp.StatusCode,
		preflightResp.Header.Get("Secure-Session-Registration"),
		preflightResp.Header.Get("Set-Cookie"))

	return baseURL, certSPKIAllowlist(ts.Certificate())
}

func certSPKIAllowlist(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func newDBSCTestMiddleware(t *testing.T, origin string) *session.Middleware {
	t.Helper()
	auth, err := session.NewHMACSHA256Authenticator(make([]byte, 32))
	if err != nil {
		t.Fatalf("failed to create authenticator: %v", err)
	}
	mgr, err := session.NewManager(session.NewMemoryStore(), session.ManagerOptions{
		IdleTimeout: 1 * time.Hour,
		MaxLifetime: 24 * time.Hour,
		Cookie: session.CookieConfig{
			Name:    "__Host-session-id",
			Path:    "/",
			Persist: true,
		},
		DBSC: &session.DBSCOptions{
			GrantAuthenticator: auth,
			RefreshInterval:    5 * time.Minute,
			RegistrationPath:   "/register",
			RefreshPath:        "/dbsc/refresh",
			Origin:             origin,
		},
	})
	if err != nil {
		t.Fatalf("failed to create manager: %v", err)
	}
	mw, err := session.NewMiddleware(mgr, session.MiddlewareOptions{})
	if err != nil {
		t.Fatalf("failed to create middleware: %v", err)
	}
	return mw
}

func runDBSCChromeFlow(t *testing.T, baseURL, spkiAllowlist string) {
	if spkiAllowlist != "" {
		t.Logf("trusting test cert SPKI %s", spkiAllowlist)
	}
	co := chromeDBSCAllocatorOptions("", spkiAllowlist)

	allocCtx, cancel := chromedp.NewExecAllocator(context.Background(), co...)
	defer cancel()

	ctx, cancel := chromedp.NewContext(allocCtx)
	defer cancel()
	creationEvents := make(chan *network.EventDeviceBoundSessionEventOccurred, 8)
	refreshEvents := make(chan *network.EventDeviceBoundSessionEventOccurred, 8)
	chromedp.ListenTarget(ctx, func(event any) {
		eventDetails, ok := event.(*network.EventDeviceBoundSessionEventOccurred)
		if !ok {
			return
		}
		switch {
		case eventDetails.CreationEventDetails != nil:
			select {
			case creationEvents <- eventDetails:
			default:
			}
		case eventDetails.RefreshEventDetails != nil:
			select {
			case refreshEvents <- eventDetails:
			default:
			}
		}
	})

	// 1. Perform login
	err := chromedp.Run(ctx,
		network.Enable(),
		network.EnableDeviceBoundSessions(true),
		chromedp.Navigate(baseURL+"/login"),
		chromedp.WaitVisible(`body`, chromedp.ByQuery),
	)
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}

	select {
	case event := <-creationEvents:
		if !event.Succeeded || event.CreationEventDetails.FetchResult != network.DeviceBoundSessionFetchResultSuccess {
			t.Fatalf(
				"DBSC creation event = succeeded %v, fetch result %q, failed request %#v",
				event.Succeeded,
				event.CreationEventDetails.FetchResult,
				event.CreationEventDetails.FailedRequest,
			)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("timeout waiting for successful DBSC creation event")
	}

	// 2. Verify the server persisted the device binding.
	var bound string
	err = chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/bound"),
		chromedp.Text(`body`, &bound, chromedp.ByQuery),
	)
	if err != nil {
		t.Fatalf("check bound failed: %v", err)
	}
	if bound != "bound" {
		t.Fatalf("device binding state = %q, want bound", bound)
	}

	// 3. Verify access to protected resource
	var body string
	err = chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/protected"),
		chromedp.WaitVisible(`body`, chromedp.ByQuery),
		chromedp.Text(`body`, &body, chromedp.ByQuery),
	)
	if err != nil {
		t.Fatalf("protected navigation failed: %v", err)
	}

	if !strings.Contains(body, "protected") {
		t.Fatalf("unexpected protected page body: %q", body)
	}

	// 4. Expire the protected cookie and follow the redirect to an in-scope
	// resource. Chrome should defer that request, refresh the DBSC session, and
	// retry it with a rotated cookie.
	boundCookieBefore := chromeCookieValue(t, ctx, baseURL, testDBSCBoundCookieName)
	drainDBSCRefreshEvents(refreshEvents)
	body = ""
	err = chromedp.Run(ctx,
		chromedp.Navigate(baseURL+"/expire-bound-cookie"),
		chromedp.WaitVisible(`body`, chromedp.ByQuery),
		chromedp.Text(`body`, &body, chromedp.ByQuery),
	)
	if err != nil {
		t.Fatalf("navigation after bound cookie expiry failed: %v", err)
	}
	if !strings.Contains(body, "protected") {
		t.Fatalf("unexpected post-refresh page body: %q", body)
	}

	select {
	case event := <-refreshEvents:
		if !event.Succeeded || event.RefreshEventDetails.RefreshResult != network.RefreshEventDetailsRefreshResultRefreshed {
			t.Fatalf(
				"DBSC refresh event = succeeded %v, result %q, fetch result %q, failed request %#v",
				event.Succeeded,
				event.RefreshEventDetails.RefreshResult,
				event.RefreshEventDetails.FetchResult,
				event.RefreshEventDetails.FailedRequest,
			)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for successful DBSC refresh event")
	}

	boundCookieAfter := chromeCookieValue(t, ctx, baseURL, testDBSCBoundCookieName)
	if boundCookieAfter == boundCookieBefore {
		t.Fatal("DBSC refresh did not rotate the bound cookie")
	}
}

func chromeCookieValue(t *testing.T, ctx context.Context, url, name string) string {
	t.Helper()
	var value string
	err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		cookies, err := network.GetCookies().WithURLs([]string{url}).Do(ctx)
		if err != nil {
			return err
		}
		for _, cookie := range cookies {
			if cookie.Name == name {
				value = cookie.Value
				return nil
			}
		}
		return fmt.Errorf("cookie %q not found", name)
	}))
	if err != nil {
		t.Fatalf("read Chrome cookie: %v", err)
	}
	return value
}

func drainDBSCRefreshEvents(events <-chan *network.EventDeviceBoundSessionEventOccurred) {
	for {
		select {
		case <-events:
		default:
			return
		}
	}
}

// TestLoginResponseIncludesSecureSessionRegistration checks that the session
// stack emits DBSC registration headers over HTTPS (no Chrome DBSC required).
func TestLoginResponseIncludesSecureSessionRegistration(t *testing.T) {
	auth, err := session.NewHMACSHA256Authenticator(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := session.NewManager(session.NewMemoryStore(), session.ManagerOptions{
		IdleTimeout: time.Hour,
		DBSC: &session.DBSCOptions{
			GrantAuthenticator: auth,
			RefreshInterval:    5 * time.Minute,
			RegistrationPath:   "/register",
			Origin:             "https://example.test",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mw, err := session.NewMiddleware(mgr, session.MiddlewareOptions{})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		sess := session.FromContext(r.Context())
		userKey.Set(sess, "alice")
		if err := sess.Save(r.Context(), w); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Write([]byte("ok"))
	})
	ts := httptest.NewTLSServer(mw.Wrap(mux))
	defer ts.Close()
	c := ts.Client()
	c.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/login", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	reg := resp.Header.Get("Secure-Session-Registration")
	if reg == "" {
		t.Fatal("expected Secure-Session-Registration response header")
	}
	if !strings.Contains(reg, "ES256") || !strings.Contains(reg, "/register") || !strings.Contains(reg, "challenge=") {
		t.Fatalf("unexpected Secure-Session-Registration value: %q", reg)
	}
}
