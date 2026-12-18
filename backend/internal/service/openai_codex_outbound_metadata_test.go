package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestAccountEnsureOpenAIDeviceID(t *testing.T) {
	oauthAcc := &Account{ID: 1, Platform: PlatformOpenAI, Type: AccountTypeOAuth}
	first := oauthAcc.EnsureOpenAIDeviceID()
	require.NotEmpty(t, first)
	_, err := uuid.Parse(first)
	require.NoError(t, err)
	require.Equal(t, first, oauthAcc.GetOpenAIDeviceID())
	require.Equal(t, first, oauthAcc.EnsureOpenAIDeviceID(), "EnsureOpenAIDeviceID must be idempotent")

	apiKeyAcc := &Account{ID: 2, Platform: PlatformOpenAI, Type: AccountTypeAPIKey}
	require.Empty(t, apiKeyAcc.EnsureOpenAIDeviceID())
}

func TestCodexAccountInstallationIDFallbackAndRawMetadata(t *testing.T) {
	// 1. 显式配置 openai_device_id 时直接返回该值
	accWithDevice := &Account{
		ID:       10,
		Platform: PlatformOpenAI,
		Type:     AccountTypeOAuth,
		Extra:    map[string]any{"openai_device_id": "11111111-2222-4333-8444-555555555555"},
	}
	require.Equal(t, "11111111-2222-4333-8444-555555555555", codexAccountInstallationID(accWithDevice))

	// 2. 未配置 openai_device_id 但有 chatgpt_account_id 时，按账号 namespace 确定性派生 UUIDv4
	accDerived := &Account{
		ID:          11,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "acct-stable-001"},
	}
	derived1 := codexAccountInstallationID(accDerived)
	derived2 := codexAccountInstallationID(accDerived)
	require.NotEmpty(t, derived1)
	require.Equal(t, derived1, derived2)
	_, err := uuid.Parse(derived1)
	require.NoError(t, err)

	// applyCodexClientMetadataRaw 幂等且不覆盖客户端既有值
	raw := []byte(`{"model":"gpt-5.6-sol"}`)
	updated, changed, err := applyCodexClientMetadataRaw(raw, accDerived)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, derived1, gjson.GetBytes(updated, "client_metadata.x-codex-installation-id").String())

	unchanged, changedAgain, err := applyCodexClientMetadataRaw(updated, accDerived)
	require.NoError(t, err)
	require.False(t, changedAgain)
	require.Equal(t, updated, unchanged)
}

func TestCodexFallbackMetadataConsistencyAcrossBodyAndHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Request = req

	acc := &Account{
		ID:          21,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "acct-fallback-021"},
	}
	body := map[string]any{"model": "gpt-5.6-sol"}
	changed := applyCodexFallbackClientMetadataMap(c, acc, body, "sess-third-party-01")
	require.True(t, changed)

	cm, ok := body["client_metadata"].(map[string]any)
	require.True(t, ok)
	bodyInstall, ok := cm["x-codex-installation-id"].(string)
	require.True(t, ok)
	bodyWindow, ok := cm["x-codex-window-id"].(string)
	require.True(t, ok)
	bodyTurnRaw, ok := cm[openAIWSTurnMetadataHeader].(string)
	require.True(t, ok)
	require.NotEmpty(t, bodyInstall)
	require.Contains(t, bodyWindow, ":0")
	require.NotEmpty(t, bodyTurnRaw)

	// 构造对应出站头，验证头体 turn_id / turn_started_at_unix_ms / installation_id / window_id 完全一致
	headers := make(http.Header)
	ensureCodexOutboundSessionHeaders(headers, "sess-third-party-01")
	applyCodexAccountIdentityHeaders(headers, acc, 0)
	applyCodexOutboundFallbackHeaders(c, acc, headers, false)

	require.Equal(t, bodyInstall, headers.Get("x-codex-installation-id"))
	require.Equal(t, bodyWindow, headers.Get("x-codex-window-id"))

	var bodyTurn, headerTurn map[string]any
	require.NoError(t, json.Unmarshal([]byte(bodyTurnRaw), &bodyTurn))
	require.NoError(t, json.Unmarshal([]byte(headers.Get(openAIWSTurnMetadataHeader)), &headerTurn))
	require.Equal(t, bodyTurn["turn_id"], headerTurn["turn_id"])
	require.Equal(t, bodyTurn["turn_started_at_unix_ms"], headerTurn["turn_started_at_unix_ms"])
	require.Equal(t, bodyInstall, headerTurn["installation_id"])
	require.Equal(t, bodyWindow, headerTurn["window_id"])
}

func TestCodexFallbackPreservesClientTurnMetadataAndFingerprintOverrides(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	clientTurn := `{"turn_id":"client-turn-99","sandbox":"macos-seatbelt"}`
	req.Header.Set(openAIWSTurnMetadataHeader, clientTurn)
	c.Request = req

	acc := &Account{
		ID:          22,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "acct-fallback-022"},
	}

	// 客户端已带 x-codex-turn-metadata 头时，body fallback 不应覆盖或合成冲突的 turn_metadata
	rawBody := []byte(`{"model":"gpt-5.6-sol"}`)
	updated, changed, err := applyCodexFallbackClientMetadataRaw(c, acc, rawBody, "sess-022")
	require.NoError(t, err)
	require.True(t, changed)
	require.Empty(t, gjson.GetBytes(updated, "client_metadata.x-codex-turn-metadata").String())
	require.NotEmpty(t, gjson.GetBytes(updated, "client_metadata.x-codex-installation-id").String())
	require.NotEmpty(t, gjson.GetBytes(updated, "client_metadata.x-codex-window-id").String())

	// compact 请求不注入 fallback 头
	compactHeaders := make(http.Header)
	applyCodexOutboundFallbackHeaders(c, acc, compactHeaders, true)
	require.Empty(t, compactHeaders.Get("x-codex-installation-id"))
	require.Empty(t, compactHeaders.Get(openAIWSTurnMetadataHeader))
}

func TestPassthroughOAuthForcesSSEAcceptOnNonCompact(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	req.Header.Set("Accept", "application/json")
	c.Request = req

	svc := &OpenAIGatewayService{}
	acc := &Account{
		ID:          30,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "acct-sse-030"},
	}
	upstreamReq, err := svc.buildUpstreamRequestOpenAIPassthrough(c.Request.Context(), c, acc, []byte(`{"model":"gpt-5.6-sol","prompt_cache_key":"sess-sse-030"}`), "tok")
	require.NoError(t, err)
	require.Equal(t, "text/event-stream", upstreamReq.Header.Get("accept"))
	require.NotEmpty(t, upstreamReq.Header.Get("x-codex-installation-id"))
	require.NotEmpty(t, upstreamReq.Header.Get("x-codex-window-id"))
	require.NotEmpty(t, upstreamReq.Header.Get(openAIWSTurnMetadataHeader))
}
