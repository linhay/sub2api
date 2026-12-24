package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

const testDSHTraceClientUA = "deepseek-harness/0.3.0-rc.5 (+https://github.com/deepseek-ai/deepseek-harness) dsh-profile/desktop"

func newDSHFingerprintTestContext(t *testing.T, headers map[string]string, traceClientUA string) *gin.Context {
	t.Helper()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-5.4"}`))
	c.Request.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		c.Request.Header.Set(k, v)
	}
	if traceClientUA != "" {
		SetOpsClientUserAgent(c, traceClientUA)
	}
	return c
}

func codexRewrittenInboundHeaders() map[string]string {
	return map[string]string{
		"User-Agent":                             "Codex Desktop/0.179.0-alpha.5.1 (Mac OS 27.3.0; arm64) unknown (Codex Desktop; 26.1215.41732)",
		"Originator":                             "Codex Desktop",
		"Version":                                "0.179.0-alpha.5.1",
		"OpenAI-Beta":                            "responses=experimental",
		"conversation_id":                        "conv-legacy",
		"session_id":                             "019d463e-aa50-7829-aa2b-2c2d2e2f3031",
		"x-codex-beta-features":                  "remote_compaction_v2",
		"x-codex-window-id":                      "window-1",
		"x-codex-turn-metadata":                  "{}",
		"x-codex-installation-id":                "019d463e-aa50-7829-aa2b-2c2d2e2f3032",
		"x-openai-internal-codex-responses-lite": "true",
	}
}

func requireNoCodexFingerprintHeaders(t *testing.T, h http.Header) {
	t.Helper()
	for _, name := range []string{
		"originator",
		"version",
		"openai-beta",
		"conversation_id",
	} {
		require.Empty(t, h.Get(name), "header %s must not reach an OpenAI API Key upstream", name)
	}
	for key := range h {
		require.False(t, strings.HasPrefix(strings.ToLower(strings.TrimSpace(key)), "x-codex-"),
			"Codex header %s must not reach an OpenAI API Key upstream", key)
	}
}

func requireDSHStainlessDefaults(t *testing.T, h http.Header, wantOS, wantArch string) {
	t.Helper()
	require.Equal(t, "js", h.Get("x-stainless-lang"))
	require.Equal(t, "6.40.0", h.Get("x-stainless-package-version"))
	require.Equal(t, wantOS, h.Get("x-stainless-os"))
	require.Equal(t, wantArch, h.Get("x-stainless-arch"))
	require.Equal(t, "node", h.Get("x-stainless-runtime"))
	require.Equal(t, "v22.23.2", h.Get("x-stainless-runtime-version"))
	require.Equal(t, "0", h.Get("x-stainless-retry-count"))
}

func TestApplyOpenAIApiKeyDSHFingerprint(t *testing.T) {
	apiKeyAccount := &Account{ID: 131, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Credentials: map[string]any{"api_key": "sk-test"}}
	svc := &OpenAIGatewayService{}

	t.Run("strips codex headers and restores verified client UA", func(t *testing.T) {
		c := newDSHFingerprintTestContext(t, codexRewrittenInboundHeaders(), testDSHTraceClientUA)
		h := make(http.Header)
		for k, v := range codexRewrittenInboundHeaders() {
			h.Set(k, v)
		}
		h.Set("Authorization", "Bearer sk-test")
		h.Set("Content-Type", "application/json")

		svc.applyOpenAIApiKeyDSHFingerprint(c, apiKeyAccount, h)

		requireNoCodexFingerprintHeaders(t, h)
		require.Equal(t, testDSHTraceClientUA, h.Get("user-agent"))
		require.Equal(t, "application/json", h.Get("accept"))
		require.Equal(t, "*", h.Get("accept-language"))
		require.Equal(t, "cors", h.Get("sec-fetch-mode"))
		require.Equal(t, "019d463e-aa50-7829-aa2b-2c2d2e2f3031", h.Get("session_id"))
		require.Equal(t, "019d463e-aa50-7829-aa2b-2c2d2e2f3031", h.Get("x-client-request-id"))
		require.Equal(t, "application/json", h.Get("content-type"))
		require.Equal(t, "Bearer sk-test", h.Get("authorization"))
		require.Equal(t, "true", h.Get(responsesLiteHeaderKey), "Responses Lite opt-in stays functional")
		requireDSHStainlessDefaults(t, h, "MacOS", "arm64")
	})

	t.Run("without trace projects DSH template fingerprint and keeps client SDK values", func(t *testing.T) {
		c := newDSHFingerprintTestContext(t, map[string]string{
			"User-Agent":                  "curl/8.7.1",
			"accept":                      "text/event-stream",
			"x-stainless-os":              "Linux",
			"x-stainless-arch":            "x64",
			"x-stainless-runtime-version": "v20.11.1",
		}, "")
		h := make(http.Header)
		h.Set("user-agent", "curl/8.7.1")
		h.Set("accept", "text/event-stream")
		h.Set("x-stainless-os", "Linux")
		h.Set("x-stainless-arch", "x64")
		h.Set("x-stainless-runtime-version", "v20.11.1")

		svc.applyOpenAIApiKeyDSHFingerprint(c, apiKeyAccount, h)

		require.Equal(t, openAIDSHDefaultUserAgent, h.Get("user-agent"))
		require.Equal(t, "text/event-stream", h.Get("accept"))
		require.Equal(t, "Linux", h.Get("x-stainless-os"))
		require.Equal(t, "x64", h.Get("x-stainless-arch"))
		require.Equal(t, "v20.11.1", h.Get("x-stainless-runtime-version"))
		require.Equal(t, "js", h.Get("x-stainless-lang"))
		require.Equal(t, "6.40.0", h.Get("x-stainless-package-version"))
		require.Empty(t, h.Get("x-client-request-id"), "no session_id means no synthetic request id")
	})

	t.Run("non API key accounts are untouched", func(t *testing.T) {
		accounts := []*Account{
			{ID: 1, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "acc"}},
			{ID: 2, Platform: PlatformOpenAI, Type: AccountTypeSetupToken},
			{ID: 3, Platform: "deepseek", Type: AccountTypeAPIKey, Credentials: map[string]any{"api_key": "sk-test"}},
			{ID: 4, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Credentials: map[string]any{"api_key": "sk-test", "base_url": "https://example.com/v1"}},
		}
		for _, account := range accounts {
			c := newDSHFingerprintTestContext(t, codexRewrittenInboundHeaders(), testDSHTraceClientUA)
			h := make(http.Header)
			h.Set("originator", "Codex Desktop")
			h.Set("version", "0.179.0-alpha.5.1")
			h.Set("user-agent", "Codex Desktop/0.179.0-alpha.5.1 (Mac OS 27.3.0; arm64)")

			svc.applyOpenAIApiKeyDSHFingerprint(c, account, h)

			require.Equal(t, "Codex Desktop", h.Get("originator"))
			require.Equal(t, "0.179.0-alpha.5.1", h.Get("version"))
			require.Contains(t, h.Get("user-agent"), "Codex Desktop")
			require.Empty(t, h.Get("x-stainless-lang"))
		}
	})

	t.Run("kill switch restores legacy whitelist and skips helper", func(t *testing.T) {
		disabled := &OpenAIGatewayService{cfg: &config.Config{Gateway: config.GatewayConfig{DisableOpenAIApiKeyDSHFingerprint: true}}}
		c := newDSHFingerprintTestContext(t, codexRewrittenInboundHeaders(), testDSHTraceClientUA)
		h := make(http.Header)
		h.Set("originator", "Codex Desktop")
		h.Set("user-agent", "Codex Desktop/0.179.0-alpha.5.1 (Mac OS 27.3.0; arm64)")

		disabled.applyOpenAIApiKeyDSHFingerprint(c, apiKeyAccount, h)

		require.Equal(t, "Codex Desktop", h.Get("originator"))
		require.Contains(t, h.Get("user-agent"), "Codex Desktop")
		require.True(t, disabled.openAIForwardClientHeaderAllowed(apiKeyAccount, "originator", false))
		require.True(t, disabled.openAIPassthroughClientHeaderAllowed(apiKeyAccount, "x-codex-window-id", false))
		require.False(t, disabled.openAIForwardClientHeaderAllowed(apiKeyAccount, "sec-fetch-mode", false))
		require.True(t, svc.openAIForwardClientHeaderAllowed(apiKeyAccount, "sec-fetch-mode", false))
		require.False(t, svc.openAIForwardClientHeaderAllowed(apiKeyAccount, "originator", false))
	})
}

func TestOpenAIDSHStainlessPlatform(t *testing.T) {
	cases := map[string][2]string{
		codexOSBucketMac:     {"MacOS", "arm64"},
		codexOSBucketWindows: {"Windows", "x64"},
		codexOSBucketLinux:   {"Linux", "x64"},
		"unknown":            {"MacOS", "arm64"},
	}
	for bucket, want := range cases {
		osName, arch := openAIDSHStainlessPlatform(bucket)
		require.Equal(t, want[0], osName, "bucket %s", bucket)
		require.Equal(t, want[1], arch, "bucket %s", bucket)
	}
}

func TestOpenAIApiKeyDSHFingerprintAcrossBuilders(t *testing.T) {
	svc := &OpenAIGatewayService{}
	apiKeyAccount := &Account{
		ID:          131,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeAPIKey,
		Credentials: map[string]any{"api_key": "sk-test"},
	}
	body := []byte(`{"model":"gpt-5.4","input":"ping","stream":true,"store":false,"prompt_cache_key":"019d463e-aa50-7829-aa2b-2c2d2e2f3031"}`)

	assertFingerprint := func(t *testing.T, h http.Header) {
		t.Helper()
		requireNoCodexFingerprintHeaders(t, h)
		require.Equal(t, testDSHTraceClientUA, h.Get("user-agent"))
		require.Equal(t, "application/json", h.Get("accept"))
		require.Equal(t, "*", h.Get("accept-language"))
		require.Equal(t, "cors", h.Get("sec-fetch-mode"))
		require.Equal(t, "019d463e-aa50-7829-aa2b-2c2d2e2f3031", h.Get("x-client-request-id"))
		requireDSHStainlessDefaults(t, h, "MacOS", "arm64")
	}

	t.Run("forward builder", func(t *testing.T) {
		c := newDSHFingerprintTestContext(t, codexRewrittenInboundHeaders(), testDSHTraceClientUA)
		req, err := svc.buildUpstreamRequest(context.Background(), c, apiKeyAccount, body, "sk-test", true, "019d463e-aa50-7829-aa2b-2c2d2e2f3031", false)
		require.NoError(t, err)
		assertFingerprint(t, req.Header)
	})

	t.Run("passthrough builder", func(t *testing.T) {
		c := newDSHFingerprintTestContext(t, codexRewrittenInboundHeaders(), testDSHTraceClientUA)
		req, err := svc.buildUpstreamRequestOpenAIPassthrough(context.Background(), c, apiKeyAccount, body, "sk-test")
		require.NoError(t, err)
		assertFingerprint(t, req.Header)
	})

	t.Run("websocket handshake builder", func(t *testing.T) {
		c := newDSHFingerprintTestContext(t, codexRewrittenInboundHeaders(), testDSHTraceClientUA)
		h, _, err := svc.buildOpenAIWSHeaders(
			context.Background(),
			c,
			apiKeyAccount,
			"sk-test",
			OpenAIWSProtocolDecision{Transport: OpenAIUpstreamTransportResponsesWebsocketV2},
			false,
			"",
			"",
			"019d463e-aa50-7829-aa2b-2c2d2e2f3031",
			"",
			"",
		)
		require.NoError(t, err)
		assertFingerprint(t, h)
		require.Equal(t, "019d463e-aa50-7829-aa2b-2c2d2e2f3031", h.Get("session_id"))
	})

	t.Run("images builder", func(t *testing.T) {
		c := newDSHFingerprintTestContext(t, codexRewrittenInboundHeaders(), testDSHTraceClientUA)
		c.Request.URL.Path = "/v1/images/generations"
		imageBody, err := json.Marshal(map[string]any{"model": "gpt-image-1", "prompt": "a cat"})
		require.NoError(t, err)
		req, err := svc.buildOpenAIImagesRequest(context.Background(), c, apiKeyAccount, imageBody, "application/json", "sk-test", openAIImagesGenerationsEndpoint)
		require.NoError(t, err)
		assertFingerprint(t, req.Header)
	})

	t.Run("OAuth builder keeps Codex identity", func(t *testing.T) {
		oauthAccount := &Account{ID: 79, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "acc"}}
		c := newDSHFingerprintTestContext(t, map[string]string{
			"User-Agent": "Codex Desktop/0.179.0-alpha.5.1 (Mac OS 27.3.0; arm64)",
			"Originator": "Codex Desktop",
		}, testDSHTraceClientUA)
		h := make(http.Header)
		h.Set("originator", "Codex Desktop")
		h.Set("user-agent", "Codex Desktop/0.179.0-alpha.5.1 (Mac OS 27.3.0; arm64)")
		svc.applyOpenAIApiKeyDSHFingerprint(c, oauthAccount, h)
		require.Equal(t, "Codex Desktop", h.Get("originator"))
		require.Empty(t, h.Get("x-stainless-lang"))
	})
}
