package codexwire

import "context"

type httpFidelityContextKey struct{}

// WithHTTPFidelity marks an upstream request so the repository selects the
// Codex Desktop TLS/HTTP2 transport instead of the default Go transport.
func WithHTTPFidelity(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, httpFidelityContextKey{}, true)
}

// HTTPFidelityFromContext reports whether the Codex Desktop transport marker is set.
func HTTPFidelityFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(httpFidelityContextKey{}).(bool)
	return v
}

type wsFidelityContextKey struct{}

// WithWSFidelity marks a WebSocket dial so coderOpenAIWSClientDialer uses the
// Codex Desktop rustls ClientHello and ordered upgrade handshake.
func WithWSFidelity(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, wsFidelityContextKey{}, true)
}

// WSFidelityFromContext reports whether the Codex Desktop WS dial marker is set.
func WSFidelityFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(wsFidelityContextKey{}).(bool)
	return v
}
