// Package session provides stateful HTTP sessions made of independently typed
// keys, backed by a simple key-value [Store].
//
// # Keys
//
// Session data is a set of named entries. Each entry is read and written
// through a [Key], which fixes its Go type:
//
//	var userKey = session.NewKey[User]("auth.user")
//
//	sess, err := mgr.Load(r)
//	if err != nil { ... }
//	u, ok := userKey.Get(sess)
//	userKey.Set(sess, u)
//	if err := sess.Save(r.Context(), w); err != nil { ... }
//
// Keys are normally package-level variables, so each package owns its own
// session data without a shared application-wide type. Values are encoded
// as JSON.
//
// # Persistence
//
// Changes are local to the request until [Session.Save], [Session.Renew], or
// [Session.Destroy] is called. Those methods write to storage and set cookies
// immediately, returning any error to the caller. Credential-issuing responses
// default to Cache-Control: no-store.
//
// [Manager.Load] may refresh the session's idle expiry in storage using
// [Store.Touch], rate-limited to a fraction of IdleTimeout, without modifying
// the session value or emitting Set-Cookie.
//
// # Concurrency
//
// A save writes the whole session as the request sees it, so concurrent saves
// are last-writer-wins. Read-only idle refreshes use [Store.Touch] and never
// overwrite concurrent saves.
//
// Lifecycle transitions are linearizable: once [Session.Renew] or
// [Session.Destroy] succeeds, another request still holding the old credential
// cannot write the session back or fork it, and receives [ErrRevoked].
//
// A [Session] is request-scoped and not safe for concurrent use.
package session
