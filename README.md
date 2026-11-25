# session

[![Go Reference](https://pkg.go.dev/badge/lds.li/session.svg)](https://pkg.go.dev/lds.li/session)

Stateful HTTP sessions for Go, made of independently typed keys, with
[Device Bound Session Credentials (DBSC)](https://w3c.github.io/webappsec-dbsc/)
support.

```sh
go get lds.li/session
```

```go
var userKey = session.NewKey[User]("auth.user")

mgr, err := session.NewManager(store, session.ManagerOptions{
	IdleTimeout: 8 * time.Hour,
})
mw, err := session.NewMiddleware(mgr, session.MiddlewareOptions{})

mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
	sess := session.FromContext(r.Context())
	userKey.Set(sess, User{ID: "123"})
	if err := sess.Renew(r.Context(), w, session.WithFreshLifetime()); err != nil {
		http.Error(w, "could not save session", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
})

handler := mw.Wrap(mux)
```

Manual loading without middleware uses the same `Session` API:

```go
sess, err := mgr.Load(r)
if err != nil {
	http.Error(w, "session unavailable", http.StatusServiceUnavailable)
	return
}
u, ok := userKey.Get(sess)
```

## Concepts

- **Typed keys.** Each package declares the keys it owns with `NewKey[T]`
  (no global registry). Values are JSON; `KeyMaxAge` expires a value
  independently of the session.
- **Manual-first, middleware-second.** `Manager` handles explicit `Load(r)`,
  `Save(ctx, w)`, `Renew(ctx, w, opts...)`, and `Destroy(ctx, w)`.
  `Middleware` is a separate type built on `Manager`'s public API for eager
  loading, error handling, DBSC routing, and `FromContext`.
- **Explicit persistence.** `Get`/`Set`/`Delete`/`Take` change only the
  request's view. `Save`, `Renew`, and `Destroy` write immediately, set
  cookies with `Cache-Control: no-store`, and return errors.
- **Linearizable lifecycle.** `Renew` rotates the credential (`Add` new,
  then `Delete` old) and `Destroy` revokes server-side. Stale requests
  receive `ErrRevoked`. Read-only idle refreshes use `Store.Touch` and never
  overwrite concurrent `Save`s.
- **Easy to test.** Use `&session.Session{}` directly for unit tests of key
  logic, or `NewMemoryStore()` with an injectable `Now` clock for
  deterministic expiry and concurrency tests.

## Storage

`NewMemoryStore` is included for tests and single-process development.
`sqlstore` provides a `database/sql` backend for PostgreSQL, MySQL, SQLite, and
generic SQL.

Custom backends implement `Store` (`Get` multi-key with `ExpiresAt`, `Add`,
`Replace`, `Touch`, and `Delete` returning deleted count)—supported directly
by SQL, Redis/Valkey, DynamoDB, and etcd without CAS, versions, or Lua.
Stores must not evict records before `expiresAt`. Use `storetest` to verify an
implementation.

## DBSC

Configure `ManagerOptions.DBSC` to bind sessions to a device key using
[Device Bound Session Credentials](https://w3c.github.io/webappsec-dbsc/).
`Manager.DBSCHandler()` serves the registration and refresh endpoints (and
`Middleware.Wrap` routes them automatically). Binding does not authenticate
a user or protect against CSRF.

See [DESIGN.md](DESIGN.md) for the full architecture and guarantees.
