package session

import "errors"

var (
	// ErrRevoked is returned when the session no longer exists in storage
	// because another request renewed or destroyed it after this request
	// loaded it. The Session refuses further Save and Renew calls until
	// Destroy is called.
	ErrRevoked = errors.New("session: revoked or renewed by another request")

	// ErrExpired is returned when the session's lifetime ended before a
	// change could be persisted. The Session refuses further Save and Renew
	// calls until Destroy is called.
	ErrExpired = errors.New("session: expired")

	// ErrDetached is returned when Save, Renew, or Destroy is called on a
	// Session that was not loaded by a Manager (such as a zero-value
	// &Session{} constructed in a unit test).
	ErrDetached = errors.New("session: not attached to a manager")

	// ErrTooLarge is returned when the serialized session payload exceeds
	// ManagerOptions.MaxSize.
	ErrTooLarge = errors.New("session: payload exceeds maximum size")

	// ErrDeviceBindingRequired is returned when Save is called on an
	// anonymous session created because a device-bound session arrived
	// without a valid bound proof. Handlers that intentionally establish a
	// fresh session (such as login flows) should call Renew(ctx, w,
	// WithFreshLifetime())—or fall back to it on ErrDeviceBindingRequired—
	// while Destroy clears the cookie.
	ErrDeviceBindingRequired = errors.New("session: device binding proof required")

	// ErrUnsupported is returned when an operation requires a feature that
	// is not configured on the Manager.
	ErrUnsupported = errors.New("session: operation not supported by this manager")
)
