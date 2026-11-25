package session

import (
	"context"
	"errors"
	"net/http"
)

type defaultContextKey struct{}

// MiddlewareOptions configures a [Middleware].
type MiddlewareOptions struct {
	// ErrorHandler handles errors returned by Manager.Load (such as a store
	// outage). The wrapped handler is not called. Defaults to responding with
	// 500 Internal Server Error.
	ErrorHandler func(w http.ResponseWriter, r *http.Request, err error)

	// OnUnboundRequest, when set, is called instead of the wrapped handler
	// when a device-bound session arrives without a valid bound proof. When
	// nil, the wrapped handler runs with the anonymous session returned by
	// Manager.Load (whose Save returns ErrDeviceBindingRequired).
	OnUnboundRequest func(w http.ResponseWriter, r *http.Request)
}

// Middleware eagerly loads sessions via a [Manager] and installs them in the
// request context. It is built purely on Manager's public API and is safe for
// concurrent use.
type Middleware struct {
	mgr              *Manager
	errorHandler     func(w http.ResponseWriter, r *http.Request, err error)
	onUnboundRequest func(w http.ResponseWriter, r *http.Request)
}

// NewMiddleware creates a [Middleware] backed by mgr.
func NewMiddleware(mgr *Manager, opts MiddlewareOptions) (*Middleware, error) {
	if mgr == nil {
		return nil, errors.New("session: manager is required")
	}
	errHandler := opts.ErrorHandler
	if errHandler == nil {
		errHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		}
	}
	return &Middleware{
		mgr:              mgr,
		errorHandler:     errHandler,
		onUnboundRequest: opts.OnUnboundRequest,
	}, nil
}

// Wrap returns an http.Handler that eagerly loads the request's session and
// installs it in the request context before calling next.
//
// On a store error, Wrap invokes ErrorHandler and does not call next.
// Wrap does not wrap w and does not persist anything after next returns.
func (mw *Middleware) Wrap(next http.Handler) http.Handler {
	dbscHandler := mw.mgr.DBSCHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mw.mgr.dbsc != nil && (r.URL.Path == mw.mgr.dbsc.registrationPath || r.URL.Path == mw.mgr.dbsc.refreshPath) {
			dbscHandler.ServeHTTP(w, r)
			return
		}
		sess, err := mw.mgr.Load(r)
		if err != nil {
			mw.errorHandler(w, r, err)
			return
		}
		if sess.unboundMissingProof && mw.onUnboundRequest != nil {
			mw.onUnboundRequest(w, r)
			return
		}
		ctx := context.WithValue(r.Context(), defaultContextKey{}, sess)
		ctx = context.WithValue(ctx, mw, sess)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// FromContext returns the [Session] this Middleware installed in ctx. It
// panics if this Middleware did not wrap the request.
func (mw *Middleware) FromContext(ctx context.Context) *Session {
	sess, ok := ctx.Value(mw).(*Session)
	if !ok || sess == nil {
		panic("session: request was not wrapped by this Middleware")
	}
	return sess
}

// FromContext returns the [Session] installed by the innermost [Middleware]
// that wrapped the request. It panics if no Middleware wrapped it.
func FromContext(ctx context.Context) *Session {
	sess, ok := ctx.Value(defaultContextKey{}).(*Session)
	if !ok || sess == nil {
		panic("session: request was not wrapped by Middleware")
	}
	return sess
}
