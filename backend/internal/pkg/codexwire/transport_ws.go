package codexwire

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
)

const defaultWSHandshakeTimeout = 30 * time.Second

// WSTransport implements the HTTP upgrade handshake for coder/websocket using
// the Codex Desktop rustls ClientHello (no ALPN) and the exact raw upgrade
// header order/casing captured from Codex Desktop. On 101 it returns the
// underlying connection as an io.ReadWriteCloser, which is what coderws.Dial
// expects; WebSocket framing/compression still comes from coder/websocket.
type WSTransport struct {
	dial             func(context.Context, string, string) (net.Conn, error)
	handshakeTimeout time.Duration
}

// NewWSTransport creates the Codex Desktop WebSocket handshake transport.
func NewWSTransport(proxyURL *url.URL, handshakeTimeout time.Duration) (*WSTransport, error) {
	if !SupportsFingerprintProxy(proxyURL) {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedProxy, proxyURL.Scheme)
	}
	dial, err := newFingerprintDialer(tlsfingerprint.CodexDesktopWSProfile(), proxyURL)
	if err != nil {
		return nil, err
	}
	if handshakeTimeout <= 0 {
		handshakeTimeout = defaultWSHandshakeTimeout
	}
	return &WSTransport{dial: dial, handshakeTimeout: handshakeTimeout}, nil
}

// RoundTrip performs the ordered HTTP/1.1 upgrade handshake.
func (t *WSTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("codexwire: nil websocket request")
	}
	scheme := strings.ToLower(req.URL.Scheme)
	if scheme != "https" && scheme != "wss" {
		return nil, fmt.Errorf("codexwire: websocket transport requires wss/https, got %q", req.URL.Scheme)
	}
	addr := req.URL.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(req.URL.Hostname(), "443")
	}
	ctx := req.Context()
	handshakeCtx := ctx
	var cancel context.CancelFunc
	if t.handshakeTimeout > 0 {
		handshakeCtx, cancel = context.WithTimeout(ctx, t.handshakeTimeout)
		defer cancel()
	}
	conn, err := t.dial(handshakeCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("codexwire: dial websocket upstream: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	if deadline, has := handshakeCtx.Deadline(); has {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	requestBytes := buildWSHandshakeRequest(req)
	if _, err := conn.Write(requestBytes); err != nil {
		return nil, fmt.Errorf("codexwire: write websocket upgrade: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, fmt.Errorf("codexwire: read websocket upgrade response: %w", err)
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		resp.Body = &wsUpgradeBody{conn: conn, br: br}
		ok = true
		return resp, nil
	}
	// Non-101 response: keep its body readable and make Close release the conn.
	if resp.Body == nil {
		resp.Body = &wsUpgradeBody{conn: conn, br: br}
	} else {
		resp.Body = &connClosingBody{ReadCloser: resp.Body, conn: conn}
	}
	ok = true
	return resp, nil
}

func buildWSHandshakeRequest(req *http.Request) []byte {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	path := req.URL.RequestURI()
	if path == "" {
		path = "/"
	}
	var b bytes.Buffer
	_, _ = b.WriteString("GET ")
	_, _ = b.WriteString(path)
	_, _ = b.WriteString(" HTTP/1.1\r\n")
	_, _ = b.WriteString("Host: ")
	_, _ = b.WriteString(host)
	_, _ = b.WriteString("\r\n")

	handled := make(map[string]struct{}, len(CodexWSHandshakeHeaderOrder))
	for _, entry := range CodexWSHandshakeHeaderOrder {
		handled[entry.lower] = struct{}{}
		if entry.lower == "host" {
			continue
		}
		values := headerValuesFold(req.Header, entry.lower)
		if entry.lower == "connection" && len(values) == 0 {
			values = []string{"Upgrade"}
		}
		if entry.lower == "upgrade" && len(values) == 0 {
			values = []string{"websocket"}
		}
		if entry.lower == "sec-websocket-version" && len(values) == 0 {
			values = []string{"13"}
		}
		for _, value := range values {
			if strings.TrimSpace(value) == "" {
				continue
			}
			_, _ = b.WriteString(entry.canonical)
			_, _ = b.WriteString(": ")
			_, _ = b.WriteString(value)
			_, _ = b.WriteString("\r\n")
		}
	}

	// Unknown headers: keep them after the Codex header set in sorted order,
	// lower-case like the rest of hyper's custom headers. Internal transport
	// headers Go would add (Accept-Encoding, User-Agent default) are omitted.
	unknown := make([]string, 0)
	seen := make(map[string]struct{})
	for name := range req.Header {
		lower := strings.ToLower(name)
		if _, done := handled[lower]; done {
			continue
		}
		if lower == "accept-encoding" || lower == "content-length" || lower == "host" {
			continue
		}
		if _, dup := seen[lower]; dup {
			continue
		}
		seen[lower] = struct{}{}
		unknown = append(unknown, lower)
	}
	sort.Strings(unknown)
	for _, lower := range unknown {
		for _, value := range headerValuesFold(req.Header, lower) {
			if strings.TrimSpace(value) == "" {
				continue
			}
			_, _ = b.WriteString(lower)
			_, _ = b.WriteString(": ")
			_, _ = b.WriteString(value)
			_, _ = b.WriteString("\r\n")
		}
	}
	_, _ = b.WriteString("\r\n")
	return b.Bytes()
}

func headerValuesFold(h http.Header, lowerName string) []string {
	var out []string
	for name, values := range h {
		if strings.ToLower(name) == lowerName {
			out = append(out, values...)
		}
	}
	return out
}

type wsUpgradeBody struct {
	conn net.Conn
	br   *bufio.Reader
}

func (b *wsUpgradeBody) Read(p []byte) (int, error) { return b.br.Read(p) }

func (b *wsUpgradeBody) Write(p []byte) (int, error) { return b.conn.Write(p) }

func (b *wsUpgradeBody) Close() error { return b.conn.Close() }

func (b *wsUpgradeBody) SetDeadline(t time.Time) error { return b.conn.SetDeadline(t) }

func (b *wsUpgradeBody) SetReadDeadline(t time.Time) error { return b.conn.SetReadDeadline(t) }

func (b *wsUpgradeBody) SetWriteDeadline(t time.Time) error { return b.conn.SetWriteDeadline(t) }

type connClosingBody struct {
	io.ReadCloser
	conn net.Conn
}

func (b *connClosingBody) Close() error {
	err := b.ReadCloser.Close()
	if closeErr := b.conn.Close(); err == nil {
		err = closeErr
	}
	return err
}

var _ http.RoundTripper = (*WSTransport)(nil)
