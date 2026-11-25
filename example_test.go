package session_test

import (
	"fmt"
	"log"
	"net/http"
	"time"

	"lds.li/session"
)

type User struct {
	ID string `json:"id"`
}

var userKey = session.NewKey[User]("example.user")

func Example() {
	mgr, err := session.NewManager(session.NewMemoryStore(), session.ManagerOptions{
		IdleTimeout: 8 * time.Hour,
	})
	if err != nil {
		log.Fatal(err)
	}
	mw, err := session.NewMiddleware(mgr, session.MiddlewareOptions{})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		sess := session.FromContext(r.Context())
		userKey.Set(sess, User{ID: "123"})
		if err := sess.Renew(r.Context(), w, session.WithFreshLifetime()); err != nil {
			http.Error(w, "could not save session", http.StatusServiceUnavailable)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		u, ok := userKey.Get(session.FromContext(r.Context()))
		if !ok {
			http.Error(w, "not logged in", http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprintf(w, "hello %s", u.ID)
	})
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		if err := session.FromContext(r.Context()).Destroy(r.Context(), w); err != nil {
			http.Error(w, "could not end session", http.StatusServiceUnavailable)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})

	_ = http.ListenAndServe(":8080", mw.Wrap(mux))
}
