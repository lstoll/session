# Design

This document records the architecture and public contracts for the v1
stateful session library.

## Goals & scope

- A general-purpose, stateful HTTP session library for Go.
- Strongly typed session entries without an application-wide session struct.
- Both manual loading (`mgr.Load(r)`) and a separate eager `Middleware`
  built on `Manager`'s public API, sharing one `Session` API.
- Explicit persistence (`Save`, `Renew`, `Destroy`) with clear failure and
  concurrency semantics.
- Minimal store requirements that SQL, Redis/Valkey, DynamoDB, etcd, and
  memory all satisfy without CAS, versions, or Lua scripting.
- First-class Device Bound Session Credentials (DBSC) support.

**Deferred from v1:** an encrypted cookie-backed manager. Typed `Key[T]`
accessors can be shared later, but a cookie backend cannot honor `Destroy`'s
server-side revocation contract (copied cookies remain valid until expiry),
so v1 focuses on getting the stateful contract right first.

## Data model: typed keys

Session data is a set of named entries, each accessed through a `Key[T]`
declared as a package-level variable:

```go
var userKey = session.NewKey[User]("auth.user")
```

- **Compile-time consistency & ownership:** `Key[T]` gives compile-time type
  safety to all callers sharing that declaration. There is **no process-global
  key registry**—each persisted key name has one owning package (by convention,
  package-prefixed). Avoiding global state lets tests exercise schema
  evolution (`Key[V1]` vs `Key[V2]`), run isolated subtests, and use multiple
  `Manager`s cleanly.
- **Per-key expiry:** `KeyMaxAge(d)` limits how long a value lives after it
  is set; expired entries are treated as absent and pruned on the next write.
- **Encoding:** Values are JSON (no pluggable codec).
  - `Set(sess, v)` encodes at call time so later mutations to `v` don't
    alias. Encoding errors attach to that pending change and are returned
    on `Save`/`Renew`; calling `Get` before then returns `(zero, false)`
    without invoking `KeyErrorHandler`. A subsequent `Set`/`Delete` of the
    same key replaces the error, and `Destroy` discards it.
  - `Get(sess)` returns an independent copy decoded from the stored bytes.
    A stored value that fails to decode (e.g., after a schema change) is
    treated as absent and reported to `KeyErrorHandler`.
- **`Take(sess)` is local-only:** `Take` is `Get` followed by `Delete` in
  the request's view, persisted on `Save`. It is suitable for flash messages
  and non-critical one-shot UI state. It does **not** guarantee cross-request
  single consumption across racing requests; flows requiring strict single
  use (e.g., passkey/WebAuthn challenges or double-spend guards) should use
  their own atomic primitive.
- **Direct `*Session` receiver:** Keys take `*Session`, not `context.Context`.
  A zero-value `&session.Session{}` works directly in unit tests for
  `Get`/`Set`/`Delete`/`Take` (calling `Save`/`Renew`/`Destroy` on a detached
  session returns an error).

## Loading & persistence

`Manager` handles session mechanics explicitly and never writes HTTP error
responses on its own. `Middleware` is a separate type built purely on
`Manager`'s public API:

```go
// Manual (Manager only)
sess, err := mgr.Load(r)
if err != nil { ... }
userKey.Set(sess, u)
if err := sess.Save(r.Context(), w); err != nil { ... }

// Middleware (separate type over Manager)
mw := session.NewMiddleware(mgr, session.MiddlewareOptions{...})
mux := mw.Wrap(handler)
// inside handler:
sess := session.FromContext(r.Context())
if err := sess.Save(r.Context(), w); err != nil { ... }
```

- **Separation of concerns:** `Manager` returns errors and session state
  directly; `Middleware` owns HTTP-level policy (`ErrorHandler`, DBSC
  endpoint routing, `OnUnboundRequest`, and context lookup). Because
  `Middleware` uses only `Manager`'s public methods, custom routers and
  adapters have the exact same capabilities.
- **Eager `Middleware.Wrap`:** Calls `mgr.Load(r)` before `next`. On a
  store outage, `Middleware` invokes `ErrorHandler` (default: 500) and does
  **not** call `next`—a store outage never degrades silently into an empty
  session. `FromContext(ctx)` is a plain context lookup (panics if not
  wrapped; `mw.FromContext(ctx)` selects one when multiple middlewares wrap
  a request). Routes that shouldn't pay for a store read simply aren't
  wrapped, or use manual `mgr.Load(r)`.
- **Explicit `Save(ctx, w)`, `Renew(ctx, w, opts...)`, `Destroy(ctx, w)`:**
  - Persist immediately and write `Set-Cookie` immediately; no deferred
    auto-commit hooks.
  - Taking `ctx` preserves spans, loggers, and deadlines added by middleware
    inside `Wrap`.
  - Taking `w` keeps the API identical in manual and middleware modes and
    avoids wrapping `http.ResponseWriter` (preserving `Flusher`, `Hijacker`,
    `ResponseController`, and buffering middleware). Calling `Save` after
    `w.WriteHeader` follows standard `net/http` behavior (no
    `ErrHeadersWritten`).
- **Caching headers:** Credential-issuing responses (`Save`, `Renew`,
  `Destroy`, and DBSC endpoints) default to `Cache-Control: no-store`
  (RFC 9111 §§4.1, 7.3). Read-only personalized responses leave cache policy
  to the application.
- **Idle-deadline refresh on reads:** `Load(r)` extends the store expiry via
  rate-limited `Store.Touch` (at most once per small fraction of
  `IdleTimeout`; failures ignored). Because `Cookie.Persist` requires
  `MaxLifetime` and sets cookie `Max-Age` from remaining `MaxLifetime` (not
  `IdleTimeout`), read-only requests never need `w` or `Set-Cookie`—so
  manual `Load(r)` and `Middleware.Wrap` behave identically for users
  browsing read-only pages for hours, and `Touch` never overwrites
  concurrent `Save`s.

## Configuration

`ManagerOptions` is a flat struct (no embedded `Options` stutter):

- `MaxLifetime`: absolute session age from `CreatedAt` (default 24h when
  both `MaxLifetime` and `IdleTimeout` are zero).
- `IdleTimeout`: sliding inactivity limit enforced server-side via `Touch`.
- `MaxSize`: maximum serialized session payload size (default 64 KiB) to
  bound store memory and latency.
- `Cookie`: `CookieConfig` with:
  - `Name`: defaults to `"__Host-session"` when `Insecure` is false, or
    `"session"` when `Insecure` is true. Explicitly passing a `__Host-` or
    `__Secure-` name with `Insecure: true` fails fast in `NewManager`.
  - `Path` (default `"/"`), `SameSite` (default `http.SameSiteLaxMode`),
    `Insecure` (dev only).
  - `Persist`: sets cookie `Max-Age` from remaining `MaxLifetime`; requires
    `MaxLifetime > 0`.
- `IDAuthenticator`: optional MAC on the cookie credential (domain-separated
  with `"session:id:v1"`) so forged/malformed cookies skip the store lookup.
- `DBSC`: optional `*DBSCOptions`.
- `KeyErrorHandler`: callback (or logger) for stored values that fail to
  decode.
- `Now`: optional clock (`func() time.Time`, defaults to `time.Now`) for
  deterministic expiry and DBSC tests.

`MiddlewareOptions` (configured separately on `NewMiddleware`) holds
HTTP-level policy: `ErrorHandler`, `OnUnboundRequest`, etc.

## Lifecycle & failure semantics

A `Session` holds the loaded/last-written record plus pending key changes.

| Situation | Result |
|---|---|
| New session, `Save` with no resulting keys | No-op; stays unpersisted |
| New session, `Renew` | Creates the session, even with no keys |
| Existing session, `Save` with no pending changes | No-op |
| Successful `Save`, `Renew`, `Destroy` | Clears pending changes and installs the written record |
| Pending encoding error | `Save`/`Renew` return it before writing; pending changes kept |
| `ErrRevoked`, `ErrExpired` | Session is dead: later `Save`/`Renew` return the same error. Never silently becomes a new session |
| `Destroy` | Deletes server-side record (and binding if it won), expires cookie, discards pending changes/errors; session becomes new and empty |
| Store or network error | Outcome may be unknown (write may commit then time out). No rollback; pending changes kept |

`IsNew()` becomes false only on a successful `Save`/`Renew`, and true only
on a successful `Destroy`.

**`Renew` semantics:**
- Preserves `CreatedAt`, data, and DBSC binding by default, so rotating a
  credential near `MaxLifetime` doesn't extend it. Pass `WithFreshLifetime()`
  (e.g., at login when transitioning from an anonymous pre-login session) to
  reset `CreatedAt` in one atomic operation—single `Set-Cookie`, keeps DBSC
  binding, preserves pre-login data on failure.
- Executes `Add(newKey)` first, then `Delete(oldKey)` checking `deleted > 0`:
  - If `Add(newKey)` fails, `oldKey` is untouched and the session remains
    usable.
  - If `Delete(oldKey)` returns `deleted == 0`, another `Renew` or `Destroy`
    already won: `Renew` best-effort deletes `newKey`, marks the session
    dead, and returns `ErrRevoked`.
  - If `Delete(oldKey)` fails with a network/store error, the outcome is
    unknown (same as any network write) and `newKey` is never sent in a
    cookie.

**`Destroy` semantics:**
- Promises **server-side revocation**: once `Destroy` succeeds, previously
  copied cookies for that credential stop working immediately.
- Deletes `oldKey` first, and **only deletes `bindKey` if `deleted > 0`**.
  If `Destroy` loses a race to `Renew`, it leaves the renewed session's DBSC
  binding intact.

## Concurrency

- **Session data is whole-record last-writer-wins** across concurrent `Save`
  calls. Keep values that must stay consistent together in one key.
- **Read-only idle refreshes never clobber writes** because `Load` uses
  `Store.Touch` rather than `Replace`.
- **Lifecycle transitions are linearizable:**
  - Records are keyed by a hash of the full credential (`id.secret`).
  - `Save` uses `Replace` (fails on missing/expired record → `ErrRevoked`).
  - `Renew` vs `Renew` and `Renew` vs `Destroy` elect a single winner via
    `Delete(oldKey)`'s deleted count—no session forking, no resurrection of
    destroyed sessions, and no binding stripped by a losing `Destroy`.

## Store contract

```go
type Item struct {
    Value     []byte
    ExpiresAt time.Time
    Found     bool
}

type Store interface {
    Get(ctx context.Context, keys ...string) ([]Item, error)
    Add(ctx context.Context, key string, expiresAt time.Time, value []byte) (added bool, err error)
    Replace(ctx context.Context, key string, expiresAt time.Time, value []byte) (replaced bool, err error)
    Touch(ctx context.Context, key string, expiresAt time.Time) (touched bool, err error)
    Delete(ctx context.Context, keys ...string) (deleted int, err error)
}
```

Maps directly onto SQL (`SELECT`, `INSERT`, `UPDATE`, `DELETE` with
`RowsAffected`), Redis/Valkey (pipelined `GET`+`PTTL`, `SET NX`, `SET XX`,
`PEXPIREAT`, `DEL`), DynamoDB (`BatchGetItem` and conditional writes/updates),
etcd, and memory. No versions, no retry loops, no Lua.

- **Atomic per key.** Multi-key operations need not be atomic as a group.
- **Multi-key `Get`** loads session record and DBSC binding in one round
  trip. `Item.ExpiresAt` lets `Load` check `IdleTimeout` and rate-limit
  `Touch` without mutating the stored value.
- **Key layout:** `s:{<id hash>}:rec` and `s:{<id hash>}:bind`. The braces
  keep a session's keys in one Redis Cluster hash slot.
- **Wire format:** All persisted values carry a 1-byte version prefix for
  forward-compatible format evolution.
- **Expiry:** Stores may delete after `expiresAt` but **must not evict
  before** (eviction caches like memcached or evicting Redis are unsuitable,
  as early eviction of `…:bind` would silently unbind a session). `Get` need
  not hide expired records (the library checks `Item.ExpiresAt` and
  `CreatedAt + MaxLifetime`), but **`Add`, `Replace`, and `Touch` must treat
  expired-but-unswept records as absent** so SQL and Redis behave identically
  in `kvtest`.
- **User-level revocation** ("log out all devices") is intentionally outside
  the KV store contract; apps can compare a user-level timestamp/version
  against `sess.CreatedAt()`.

## DBSC

Configured via `ManagerOptions.DBSC`. DBSC binds a session to a device key;
it does not authenticate a user and does not replace CSRF protection (pair
with `SameSite=Lax` and `http.CrossOriginProtection` / CSRF tokens).

| Piece | Purpose | Storage |
|---|---|---|
| Registration challenge | Freshness of registration proof | None: signed |
| Refresh challenge | Freshness of refresh proof | None: signed |
| Bound cookie | Short-lived proof device recently refreshed | None: signed grant |
| Binding (`id`, `alg`, `jwk`) | Verifies proofs; marks session as bound | Own `…:bind` record |

- **Domain-separated MACs:** Challenges and bound grants use
  `GrantAuthenticator` with distinct versioned prefixes
  (`"session:dbsc-reg:v1"`, `"session:dbsc-ref:v1"`, `"session:dbsc-grant:v1"`)
  and length-prefixed fields, safe even if shared with `IDAuthenticator`.
  Challenges have a short TTL (1–2 minutes); strict single-use `jti` store
  writes are not done by default.
- **Separate binding record (`s:{<id hash>}:bind`):**
  - Registration checks the session is live and `Add`s the binding record
    (first registration wins; same-key retry gets existing instructions;
    different key rejected).
  - Ordinary `Save` never touches `…:bind`, preventing stale-save downgrade.
  - `Renew` keeps it automatically. `Destroy` deletes it only if `Destroy`
    actually deleted the session record.
  - Idle refresh `Touch`es `…:bind` first and `…:rec` second so the binding
    never expires before the session.
- **Bound cookie & `Renew`:** The bound grant is tied to `(id, binding ID)`.
  `Renew` keeps both and **never reissues or extends** the bound cookie—so
  a stolen session + bound cookie cannot bypass DBSC via repeated `Renew`.
- **`DeviceBound()` and missing proofs:**
  - `sess.DeviceBound()` is `true` **only** when the session has an enrolled
    device **and** this request presented a valid bound cookie.
  - When a bound session arrives without a valid bound cookie (stolen cookie,
    transient refresh timeout, or a browser whose DBSC session ended after a
    4xx refresh), `Load` returns an anonymous session (`DeviceBound() == false`,
    no user data) whose `Save` returns `ErrDeviceBindingRequired` instead of
    overwriting the existing session cookie (so a background request can't
    sign the browser out while it is refreshing, and `/dbsc/refresh` still
    finds the original binding), while `Renew` and `Destroy` are allowed to
    replace/clear it (so `/login` and `/logout` recover a browser that gave
    up on DBSC). `MiddlewareOptions.OnUnboundRequest` allows strict 401/403
    on API routes.
- **Endpoints & offers:** `mgr.DBSCHandler()` exposes `RegistrationPath` and
  `RefreshPath` as a standalone `http.Handler` (and `Middleware.Wrap` routes
  them automatically). Successful `Save` and `Renew` emit
  `Secure-Session-Registration` while unbound and same-site (stateless
  challenge, zero storage writes); `OfferDeviceBinding` covers responses
  that don't save. Proof verification lives in `internal/dbscproof`.

## Testing

- Pure unit tests of key logic use `&session.Session{}` directly.
- Integration tests use `NewMemoryStore()` + injectable `Now` clock with
  `httptest.NewRequest` / `httptest.NewRecorder` (manual `Load` or `Wrap`).
- Deterministic concurrency tests cover:
  - Stale `Save` vs `Renew` and `Destroy`
  - `Renew` vs `Renew` and `Renew` vs `Destroy` (including verifying a losing
    `Destroy` doesn't strip the DBSC binding)
  - `Renew` failing at `Add` (old session preserved) and failing at `Delete`
  - Read-only `Load` idle `Touch` racing `Save`
  - Registration racing `Save`, `Destroy`, and another registration
  - Idle refresh failing between binding `Touch` and record `Touch`
  - Bound session missing proof: background `Save` cannot clobber cookie;
    `Renew`/`Destroy` can recover
- Browser DBSC behavior is verified via the Chrome `e2e` harness; store
  implementations are verified via `kvtest`.
