package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestApplyOpenAICodexRequiredHeaders(t *testing.T) {
	oauth := &Account{Platform: PlatformOpenAI, Type: AccountTypeOAuth}
	apiKey := &Account{Platform: PlatformOpenAI, Type: AccountTypeAPIKey}

	t.Run("OAuth responses defaults to tools and usage.attribution exclusion and stream fields", func(t *testing.T) {
		h := make(http.Header)
		applyOpenAICodexRequiredHeaders(h, oauth, false)
		require.Equal(t, "tools,usage.attribution", h.Get("x-codex-exclude"))
		require.Equal(t, openAICodexDefaultExcludeStreamFieldsHeader, h.Get("x-codex-exclude-stream-fields"))
	})

	t.Run("OAuth responses preserves valid retain value tools and custom stream exclude", func(t *testing.T) {
		h := make(http.Header)
		h.Set("x-codex-exclude", "tools")
		h.Set("x-codex-exclude-stream-fields", "delta.sequence_number")
		applyOpenAICodexRequiredHeaders(h, oauth, false)
		require.Equal(t, "tools", h.Get("x-codex-exclude"))
		require.Equal(t, "delta.sequence_number", h.Get("x-codex-exclude-stream-fields"))
	})

	t.Run("OAuth responses normalizes invalid inbound value to default", func(t *testing.T) {
		h := make(http.Header)
		h.Set("x-codex-exclude", "unexpected-value")
		applyOpenAICodexRequiredHeaders(h, oauth, false)
		require.Equal(t, "tools,usage.attribution", h.Get("x-codex-exclude"))
		require.Equal(t, openAICodexDefaultExcludeStreamFieldsHeader, h.Get("x-codex-exclude-stream-fields"))
	})

	for _, test := range []struct {
		name    string
		account *Account
		compact bool
	}{
		{name: "compact", account: oauth, compact: true},
		{name: "api key", account: apiKey},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := make(http.Header)
			applyOpenAICodexRequiredHeaders(h, test.account, test.compact)
			require.Empty(t, h.Get("x-codex-exclude"))
			require.Empty(t, h.Get("x-codex-exclude-stream-fields"))
		})
	}
}

func TestOpenAICodexTransportHeadersReachUpstream(t *testing.T) {
	gin.SetMode(gin.TestMode)
	oauth := &Account{
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "chatgpt-acc"},
	}
	apiKey := &Account{Platform: PlatformOpenAI, Type: AccountTypeAPIKey}
	body := []byte(`{"model":"gpt-5.5","input":"hello"}`)
	httpPassthrough := map[string]string{
		"x-codex-exclude-stream-fields": "delta.sequence_number,reasoning.added.encrypted_content",
		"x-openai-memgen-request":       "true",
		"x-openai-subagent":             "collab_spawn",
		"traceparent":                   "00-00000000000000000000000000000011-0000000000000022-01",
		"tracestate":                    "vendor=value",
	}

	newContext := func(path string, extra map[string]string) *gin.Context {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, path, nil)
		for name, value := range httpPassthrough {
			c.Request.Header.Set(name, value)
		}
		c.Request.Header.Set("x-responsesapi-include-timing-metrics", "true")
		c.Request.Header.Set("x-oai-attestation", "signed-for-another-thread")
		for name, value := range extra {
			if value == "" {
				c.Request.Header.Del(name)
			} else {
				c.Request.Header.Set(name, value)
			}
		}
		return c
	}
	requireGeneratedAttestation := func(t *testing.T, h http.Header) {
		t.Helper()
		raw := h.Get("x-oai-attestation")
		require.NotEmpty(t, raw)
		require.NotEqual(t, "signed-for-another-thread", raw)
		var envelope struct {
			V int    `json:"v"`
			S int    `json:"s"`
			T string `json:"t"`
		}
		require.NoError(t, json.Unmarshal([]byte(raw), &envelope))
		require.Equal(t, 1, envelope.V)
		require.Equal(t, 0, envelope.S)
		require.True(t, strings.HasPrefix(envelope.T, "v1."))
		payload, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(envelope.T, "v1."))
		require.NoError(t, err)
		require.Contains(t, string(payload), "com.openai.codex")
	}
	requireHTTPPassthrough := func(t *testing.T, h http.Header) {
		t.Helper()
		for name, value := range httpPassthrough {
			require.Equal(t, value, h.Get(name))
		}
		// Codex CLI only sends timing metrics on WS handshakes, never HTTP.
		require.Empty(t, h.Get("x-responsesapi-include-timing-metrics"))
		requireGeneratedAttestation(t, h)
	}
	requireNoTransportHeaders := func(t *testing.T, h http.Header) {
		t.Helper()
		require.Empty(t, h.Get("x-codex-exclude"))
		for name := range httpPassthrough {
			require.Empty(t, h.Get(name))
		}
		require.Empty(t, h.Get("x-responsesapi-include-timing-metrics"))
		require.Empty(t, h.Get("x-oai-attestation"))
	}
	requireOAuthCompactHeaders := func(t *testing.T, h http.Header) {
		t.Helper()
		require.Empty(t, h.Get("x-codex-exclude"))
		for name := range httpPassthrough {
			require.Empty(t, h.Get(name))
		}
		require.Empty(t, h.Get("x-responsesapi-include-timing-metrics"))
		requireGeneratedAttestation(t, h)
	}

	t.Run("oauth forward responses", func(t *testing.T) {
		c := newContext("/v1/responses", nil)
		req, err := (&OpenAIGatewayService{}).buildUpstreamRequest(
			c.Request.Context(), c, oauth, body, "token", true, "", true,
		)
		require.NoError(t, err)
		require.Equal(t, "tools,usage.attribution", req.Header.Get("x-codex-exclude"))
		require.Equal(t, codexCLIVersion, req.Header.Get("version"))
		requireHTTPPassthrough(t, req.Header)
	})

	t.Run("oauth forward responses preserves inbound tools exclude and injects default stream exclusions when absent", func(t *testing.T) {
		c := newContext("/v1/responses", map[string]string{
			"x-codex-exclude":               "tools",
			"x-codex-exclude-stream-fields": "",
		})
		req, err := (&OpenAIGatewayService{}).buildUpstreamRequest(
			c.Request.Context(), c, oauth, body, "token", true, "", true,
		)
		require.NoError(t, err)
		require.Equal(t, "tools", req.Header.Get("x-codex-exclude"))
		require.Equal(t, openAICodexDefaultExcludeStreamFieldsHeader, req.Header.Get("x-codex-exclude-stream-fields"))
		require.Equal(t, codexCLIVersion, req.Header.Get("version"))
	})

	t.Run("oauth forward compact", func(t *testing.T) {
		c := newContext("/v1/responses/compact", map[string]string{
			"x-codex-exclude": "tools,usage.attribution",
		})
		req, err := (&OpenAIGatewayService{}).buildUpstreamRequest(
			c.Request.Context(), c, oauth, body, "token", false, "", true,
		)
		require.NoError(t, err)
		require.Equal(t, codexCLIVersion, req.Header.Get("version"))
		requireOAuthCompactHeaders(t, req.Header)
	})

	t.Run("api key forward responses", func(t *testing.T) {
		c := newContext("/v1/responses", map[string]string{
			"x-codex-exclude": "tools,usage.attribution",
		})
		req, err := (&OpenAIGatewayService{}).buildUpstreamRequest(
			c.Request.Context(), c, apiKey, body, "token", true, "", false,
		)
		require.NoError(t, err)
		requireNoTransportHeaders(t, req.Header)
	})

	t.Run("oauth passthrough responses", func(t *testing.T) {
		c := newContext("/v1/responses", nil)
		req, err := (&OpenAIGatewayService{}).buildUpstreamRequestOpenAIPassthrough(
			c.Request.Context(), c, oauth, body, "token",
		)
		require.NoError(t, err)
		require.Equal(t, "tools,usage.attribution", req.Header.Get("x-codex-exclude"))
		requireHTTPPassthrough(t, req.Header)
	})

	t.Run("oauth passthrough responses preserves inbound tools exclude", func(t *testing.T) {
		c := newContext("/v1/responses", map[string]string{
			"x-codex-exclude": "tools",
		})
		req, err := (&OpenAIGatewayService{}).buildUpstreamRequestOpenAIPassthrough(
			c.Request.Context(), c, oauth, body, "token",
		)
		require.NoError(t, err)
		require.Equal(t, "tools", req.Header.Get("x-codex-exclude"))
	})

	t.Run("oauth passthrough compact", func(t *testing.T) {
		c := newContext("/v1/responses/compact", map[string]string{
			"x-codex-exclude": "tools,usage.attribution",
		})
		req, err := (&OpenAIGatewayService{}).buildUpstreamRequestOpenAIPassthrough(
			c.Request.Context(), c, oauth, body, "token",
		)
		require.NoError(t, err)
		requireOAuthCompactHeaders(t, req.Header)
	})

	t.Run("api key passthrough responses", func(t *testing.T) {
		c := newContext("/v1/responses", map[string]string{
			"x-codex-exclude": "tools,usage.attribution",
		})
		req, err := (&OpenAIGatewayService{}).buildUpstreamRequestOpenAIPassthrough(
			c.Request.Context(), c, apiKey, body, "token",
		)
		require.NoError(t, err)
		requireNoTransportHeaders(t, req.Header)
	})

	buildWS := func(t *testing.T, account *Account, extra map[string]string) http.Header {
		t.Helper()
		c := newContext("/v1/responses", extra)
		headers, _, err := (&OpenAIGatewayService{}).buildOpenAIWSHeaders(
			context.Background(),
			c,
			account,
			"token",
			OpenAIWSProtocolDecision{Transport: OpenAIUpstreamTransportResponsesWebsocketV2},
			true,
			"",
			"",
			"",
			"",
			"",
		)
		require.NoError(t, err)
		return headers
	}

	t.Run("oauth websocket handshake", func(t *testing.T) {
		headers := buildWS(t, oauth, nil)
		require.Equal(t, "tools,usage.attribution", headers.Get("x-codex-exclude"))
		require.Equal(t, codexCLIVersion, headers.Get("version"))
		for name, value := range httpPassthrough {
			require.Equal(t, value, headers.Get(name))
		}
		require.Equal(t, "true", headers.Get("x-responsesapi-include-timing-metrics"))
		requireGeneratedAttestation(t, headers)
	})

	t.Run("oauth websocket handshake preserves retain exclude and rejects non-true timing metrics", func(t *testing.T) {
		headers := buildWS(t, oauth, map[string]string{
			"x-codex-exclude":                       "tools",
			"x-responsesapi-include-timing-metrics": "client-supplied",
		})
		require.Equal(t, "tools", headers.Get("x-codex-exclude"))
		require.Empty(t, headers.Get("x-responsesapi-include-timing-metrics"))
	})

	t.Run("api key websocket handshake", func(t *testing.T) {
		requireNoTransportHeaders(t, buildWS(t, apiKey, map[string]string{
			"x-codex-exclude": "tools,usage.attribution",
		}))
	})

	t.Run("ws pool compatibility separates distinct handshake negotiation headers", func(t *testing.T) {
		hDefault := buildWS(t, oauth, nil)
		hRetain := buildWS(t, oauth, map[string]string{"x-codex-exclude": "tools"})
		hCustomStreamExclude := buildWS(t, oauth, map[string]string{"x-codex-exclude-stream-fields": "delta.sequence_number"})
		hNoTiming := buildWS(t, oauth, map[string]string{"x-responsesapi-include-timing-metrics": ""})

		keyDefault := normalizeOpenAIWSHandshakeCompatibility(oauth, hDefault)
		keyRetain := normalizeOpenAIWSHandshakeCompatibility(oauth, hRetain)
		keyCustomStreamExclude := normalizeOpenAIWSHandshakeCompatibility(oauth, hCustomStreamExclude)
		keyNoTiming := normalizeOpenAIWSHandshakeCompatibility(oauth, hNoTiming)

		require.NotEqual(t, keyDefault, keyRetain)
		require.NotEqual(t, keyDefault, keyCustomStreamExclude)
		require.NotEqual(t, keyDefault, keyNoTiming)
	})
}
