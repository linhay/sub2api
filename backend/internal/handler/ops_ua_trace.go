package handler

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"strconv"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

const opsUAHeader = "X-Tod-Ua-Trace"
const opsUAKey = "ops_gateway_ua_trace"

type gatewayUAs struct{ client, forwarded string }

// Authenticate at arrival, before a long-running stream can age out the trace.
// Never forward diagnostic headers to a provider, even if telemetry is disabled.
func consumeGatewayUA(c *gin.Context, now int64) {
	if c.Request == nil {
		return
	}
	values := c.Request.Header.Values(opsUAHeader)
	c.Request.Header.Del(opsUAHeader)
	if len(values) != 1 || len(values[0]) > 768 {
		return
	}
	secret := os.Getenv("TOD_UA_TRACE_SECRET")
	if len(secret) < 32 {
		return
	}
	parts := strings.Split(values[0], ".")
	if len(parts) != 4 || parts[0] != "v1" {
		return
	}
	ts, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || ts < now-300 || ts > now+300 {
		return
	}
	forwarded := strings.TrimSpace(c.GetHeader("User-Agent"))
	mac := hmac.New(sha256.New, []byte(secret))
	if _, err := mac.Write([]byte(strings.Join(parts[:3], ".") + "\n" + forwarded)); err != nil {
		return
	}
	enc := base64.RawURLEncoding
	if !hmac.Equal([]byte(enc.EncodeToString(mac.Sum(nil))), []byte(parts[3])) {
		return
	}
	raw, err := enc.DecodeString(parts[2])
	if err != nil || len(raw) > opsErrorLogMaxUserAgentBytes {
		return
	}
	entry := gatewayUAs{normalizeOpsPersistentUserAgent(string(raw)), normalizeOpsPersistentUserAgent(forwarded)}
	c.Set(opsUAKey, entry)
	// S2A-CODEX-008: expose the verified client UA to the service layer so
	// OpenAI API Key egress can restore the real client identity instead of the
	// Router-rewritten Codex User-Agent.
	service.SetOpsClientUserAgent(c, entry.client)
}

// snapshotOpsUAs captures the three UA stages while the gin context is still
// alive, for dedicated error builders that queue entries asynchronously.
func snapshotOpsUAs(c *gin.Context) (client, gateway, upstream string) {
	if c == nil {
		return "", "", ""
	}
	if value, ok := c.Get(opsUAKey); ok {
		if ua, ok := value.(gatewayUAs); ok {
			client, gateway = ua.client, ua.forwarded
		}
	}
	return client, gateway, service.OpsLastUpstreamUserAgent(c)
}

func applyOpsUAs(c *gin.Context, entry *service.OpsInsertErrorLogInput, allowCurrent bool) {
	if value, ok := c.Get(opsUAKey); ok {
		if ua, ok := value.(gatewayUAs); ok {
			entry.ClientUserAgent, entry.GatewayUserAgent = ua.client, ua.forwarded
		}
	}
	// Recovered errors belong to the failed attempt.
	for i := len(entry.UpstreamErrors) - 1; i >= 0; i-- {
		if event := entry.UpstreamErrors[i]; event != nil {
			entry.UpstreamUserAgent = event.UpstreamUserAgent
			return
		}
	}
	if allowCurrent {
		entry.UpstreamUserAgent = service.OpsLastUpstreamUserAgent(c)
	}
}
