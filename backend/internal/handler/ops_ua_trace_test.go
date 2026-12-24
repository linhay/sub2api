package handler

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

func TestOpsGatewayUA(t *testing.T) {
	const trace = "v1.1800000000.ZGVlcHNlZWstaGFybmVzcw.UyMHxo8Vgkz_grf5vUvOu67m6_tzhPDE9YITrkfgHMs"
	t.Setenv("TOD_UA_TRACE_SECRET", strings.Repeat("x", 32))
	for _, tc := range []struct {
		ua, token string
		now       int64
		valid     bool
	}{
		{"Codex Desktop", trace, 1800000000, true},
		{"Codex Desktop", trace, 1800000301, false},
		{"different", trace, 1800000000, false},
		{"Codex Desktop", trace + "x", 1800000000, false},
		{"Codex Desktop", "", 1800000000, false},
	} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest("POST", "/v1/chat/completions", nil)
		c.Request.Header.Set("User-Agent", tc.ua)
		c.Request.Header.Set(opsUAHeader, tc.token)
		consumeGatewayUA(c, tc.now)
		if len(c.Request.Header.Values(opsUAHeader)) > 0 {
			t.Fatal("trace header leaked")
		}
		entry := &service.OpsInsertErrorLogInput{UpstreamErrors: []*service.OpsUpstreamErrorEvent{{UpstreamUserAgent: "first"}, {UpstreamUserAgent: "failed-503"}}}
		applyOpsUAs(c, entry, false)
		if entry.UpstreamUserAgent != "failed-503" {
			t.Fatal(entry.UpstreamUserAgent)
		}
		if tc.valid {
			if entry.ClientUserAgent != "deepseek-harness" || entry.GatewayUserAgent != "Codex Desktop" {
				t.Fatal("missing trace")
			}
			if got := service.OpsClientUserAgent(c); got != "deepseek-harness" {
				t.Fatalf("verified client UA not exposed to service layer: %q", got)
			}
		} else {
			if entry.ClientUserAgent != "" || entry.GatewayUserAgent != "" {
				t.Fatal("untrusted trace accepted")
			}
			if got := service.OpsClientUserAgent(c); got != "" {
				t.Fatalf("untrusted trace must not expose client UA to service layer: %q", got)
			}
		}
	}
}

func TestSnapshotOpsUAsCapturesGatewayStages(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Set(opsUAKey, gatewayUAs{client: "deepseek-harness", forwarded: "Codex Desktop"})
	client, gateway, upstream := snapshotOpsUAs(c)
	if client != "deepseek-harness" || gateway != "Codex Desktop" || upstream != "" {
		t.Fatalf("unexpected snapshot: client=%q gateway=%q upstream=%q", client, gateway, upstream)
	}
	client, gateway, upstream = snapshotOpsUAs(nil)
	if client != "" || gateway != "" || upstream != "" {
		t.Fatalf("nil context must snapshot empty UAs: %q %q %q", client, gateway, upstream)
	}
}
