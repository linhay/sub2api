package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"

	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/gin-gonic/gin"
)

const opsUpstreamUserAgentKey = "ops_upstream_user_agent"

type opsUserAgentSnapshot struct {
	accountID int64
	value     string
}

func normalizeOpsUpstreamUserAgent(value string) string {
	value = strings.TrimSpace(strings.ToValidUTF8(value, ""))
	if strings.ContainsAny(value, "\r\n\x00") {
		return ""
	}
	return strings.Clone(truncateUTF8(value, 512))
}

func setOpsUpstreamUserAgent(c *gin.Context, accountID int64, ua string) {
	if c != nil {
		c.Set(opsUpstreamUserAgentKey, opsUserAgentSnapshot{accountID, normalizeOpsUpstreamUserAgent(ua)})
	}
}

// OpsLastUpstreamUserAgent returns the active attempt's observed UA. A previous
// failure cannot supply a missing value for a later attempt.
func OpsLastUpstreamUserAgent(c *gin.Context) string { return opsAttemptUserAgent(c, 0) }

func opsAttemptUserAgent(c *gin.Context, accountID int64) string {
	if c == nil {
		return ""
	}
	value, _ := c.Get(opsUpstreamUserAgentKey)
	snapshot, _ := value.(opsUserAgentSnapshot)
	if accountID != 0 && accountID != snapshot.accountID {
		return ""
	}
	return snapshot.value
}

// Only the per-dispatch atomic is captured by trace callbacks. They can run
// after a request has finished and Gin has recycled its Context.
func traceOpsUserAgent(ctx context.Context) (context.Context, *atomic.Pointer[string]) {
	var written atomic.Pointer[string]
	trace := &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { written.Store(nil) },
		WroteHeaderField: func(key string, values []string) {
			if strings.EqualFold(key, "User-Agent") && len(values) > 0 {
				ua := values[0]
				written.Store(&ua)
			}
		},
	}
	return httptrace.WithClientTrace(ctx, trace), &written
}

func observeOpsHTTP(c *gin.Context, accountID int64, req *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
	if c == nil {
		return send(req)
	}
	setOpsUpstreamUserAgent(c, accountID, "")
	ctx, written := traceOpsUserAgent(req.Context())
	// Keep request identity: the transport can revoke GetBody, and the caller
	// checks that same request before replaying a connection reset.
	*req = *req.WithContext(ctx)
	resp, err := send(req)
	if ua := written.Load(); ua != nil {
		setOpsUpstreamUserAgent(c, accountID, *ua)
	} else if resp != nil {
		// Some custom transports do not implement httptrace. A response can
		// carry the final request after transport-side header overrides.
		if resp.Request != nil {
			req = resp.Request
		}
		setOpsUpstreamUserAgent(c, accountID, getHeaderRaw(req.Header, "User-Agent"))
	}
	return resp, err
}

func opsWSHandshakeUserAgent(written *atomic.Pointer[string], headers http.Header, conn openAIWSClientConn, status int) string {
	if ua := written.Load(); ua != nil {
		return normalizeOpsUpstreamUserAgent(*ua)
	}
	if status > 0 || conn != nil {
		return normalizeOpsUpstreamUserAgent(headers.Get("User-Agent"))
	}
	return ""
}

func doOpsHTTP(c *gin.Context, upstream HTTPUpstream, req *http.Request, proxyURL string, account *Account) (*http.Response, error) {
	return observeOpsHTTP(c, account.ID, req, func(r *http.Request) (*http.Response, error) {
		return upstream.Do(r, proxyURL, account.ID, account.Concurrency)
	})
}

func doOpsHTTPWithTLS(c *gin.Context, upstream HTTPUpstream, req *http.Request, proxyURL string, account *Account, profile *tlsfingerprint.Profile) (*http.Response, error) {
	return observeOpsHTTP(c, account.ID, req, func(r *http.Request) (*http.Response, error) {
		return upstream.DoWithTLS(r, proxyURL, account.ID, account.Concurrency, profile)
	})
}

func recordOpsWSUserAgent(c *gin.Context, accountID int64, lease *openAIWSConnLease, err error) {
	var ua string
	var dialErr *openAIWSDialError
	if lease != nil && lease.conn != nil {
		ua = lease.conn.handshakeUserAgent
	} else if errors.As(err, &dialErr) && dialErr != nil {
		ua = dialErr.handshakeUserAgent
	}
	setOpsUpstreamUserAgent(c, accountID, ua)
}
