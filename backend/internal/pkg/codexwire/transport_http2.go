package codexwire

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"

	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
)

// ErrUnsupportedProxy is returned when the fingerprint dialer cannot tunnel
// through the configured proxy scheme (for example an HTTPS proxy).
var ErrUnsupportedProxy = errors.New("unsupported proxy scheme")

// SupportsFingerprintProxy reports whether the fingerprint dialers can reach
// the target through proxyURL. HTTPS proxies require a TLS connection to the
// proxy itself, which the existing tlsfingerprint dialers do not implement;
// callers should fall back to the standard transport in that case.
func SupportsFingerprintProxy(proxyURL *url.URL) bool {
	if proxyURL == nil {
		return true
	}
	switch strings.ToLower(proxyURL.Scheme) {
	case "http", "socks5", "socks5h":
		return true
	default:
		return false
	}
}

func newFingerprintDialer(profile *tlsfingerprint.Profile, proxyURL *url.URL) (func(context.Context, string, string) (net.Conn, error), error) {
	if profile == nil {
		return nil, fmt.Errorf("nil TLS profile")
	}
	if proxyURL == nil {
		return tlsfingerprint.NewDialer(profile, nil).DialTLSContext, nil
	}
	switch strings.ToLower(proxyURL.Scheme) {
	case "socks5", "socks5h":
		return tlsfingerprint.NewSOCKS5ProxyDialer(profile, proxyURL).DialTLSContext, nil
	case "http":
		return tlsfingerprint.NewHTTPProxyDialer(profile, proxyURL).DialTLSContext, nil
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q for TLS fingerprint dialer", proxyURL.Scheme)
	}
}

func utlsConnectionState(state utls.ConnectionState) tls.ConnectionState {
	return tls.ConnectionState{
		Version:                     state.Version,
		HandshakeComplete:           state.HandshakeComplete,
		DidResume:                   state.DidResume,
		CipherSuite:                 state.CipherSuite,
		NegotiatedProtocol:          state.NegotiatedProtocol,
		ServerName:                  state.ServerName,
		PeerCertificates:            state.PeerCertificates,
		VerifiedChains:              state.VerifiedChains,
		SignedCertificateTimestamps: state.SignedCertificateTimestamps,
		OCSPResponse:                state.OCSPResponse,
		TLSUnique:                   state.TLSUnique,
	}
}

// HTTP2TransportOptions controls the Codex Desktop HTTP/2 transport.
type HTTP2TransportOptions struct {
	ProxyURL        *url.URL
	ReadIdleTimeout time.Duration
	PingTimeout     time.Duration
}

// NewHTTP2Transport builds the Codex Desktop-shaped HTTP/2 transport:
// rustls ClientHello (ALPN h2,http/1.1) + outbound HEADERS reordering.
func NewHTTP2Transport(opts HTTP2TransportOptions) (*http2.Transport, error) { //nolint:staticcheck // x/net/http2.Transport is required for custom DialTLSContext + ordered-HEADERS wrapper; std http.Transport rejects wrapped net.Conn for h2
	if !SupportsFingerprintProxy(opts.ProxyURL) {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedProxy, opts.ProxyURL.Scheme)
	}
	dialTLS, err := newFingerprintDialer(tlsfingerprint.CodexDesktopHTTPProfile(), opts.ProxyURL)
	if err != nil {
		return nil, err
	}
	tr := &http2.Transport{ //nolint:staticcheck // x/net/http2.Transport exposes dial/idle hooks needed for the ordered-HEADERS conn wrapper.
		DisableCompression: true,                 //nolint:staticcheck // S2A-CODEX-011: preserve caller Accept-Encoding verbatim.
		ReadIdleTimeout:    opts.ReadIdleTimeout, //nolint:staticcheck // S2A-CODEX-011: keep upstream HTTP/2 liveness probe.
		PingTimeout:        opts.PingTimeout,     //nolint:staticcheck // S2A-CODEX-011: keep upstream HTTP/2 liveness probe.
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) { //nolint:staticcheck // S2A-CODEX-011: custom rustls dial + ReorderHTTP2Conn.
			conn, dialErr := dialTLS(ctx, network, addr)
			if dialErr != nil {
				return nil, dialErr
			}
			var state tls.ConnectionState
			if uconn, ok := conn.(*utls.UConn); ok {
				state = utlsConnectionState(uconn.ConnectionState())
				if state.NegotiatedProtocol != "h2" {
					_ = conn.Close()
					return nil, fmt.Errorf("codexwire: ALPN negotiated %q, want h2", state.NegotiatedProtocol)
				}
			}
			return NewReorderHTTP2Conn(conn, state), nil
		},
	}
	return tr, nil
}
