package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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

func requireCodexOfficialUUIDv4(t *testing.T, id string) {
	t.Helper()
	require.Len(t, id, 36)
	require.Equal(t, strings.ToLower(id), id, "official codex installation_id must be lowercase")
	parsed, err := uuid.Parse(id)
	require.NoError(t, err)
	require.Equal(t, uuid.Version(4), parsed.Version(), "official codex installation_id must be UUIDv4")
	require.Equal(t, uuid.RFC4122, parsed.Variant(), "official codex installation_id must be RFC 4122 variant 1")
}

func TestCodexInstallationIDAccountOSConstant_FormatAndNormalization(t *testing.T) {
	// 1. 大写 openai_device_id 命中主 OS 桶时应归一化为 36 字符小写 UUID
	upperUUID := "550E8400-E29B-41D4-A716-446655440000"
	accWithDevice := &Account{
		ID:          101,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "acct-os-101"},
		Extra:       map[string]any{"openai_device_id": upperUUID},
	}
	primaryBucket := codexAccountPrimaryOSBucket(accWithDevice)
	primaryID := codexAccountOSInstallationID(accWithDevice, primaryBucket)
	requireCodexOfficialUUIDv4(t, primaryID)
	require.Equal(t, strings.ToLower(upperUUID), primaryID)

	// 2. 同一账号跨 mac / windows / linux 三个 OS 桶生成 3 个彼此不同且恒定的标准 UUIDv4
	macID := codexAccountOSInstallationID(accWithDevice, codexOSBucketMac)
	winID := codexAccountOSInstallationID(accWithDevice, codexOSBucketWindows)
	linuxID := codexAccountOSInstallationID(accWithDevice, codexOSBucketLinux)
	requireCodexOfficialUUIDv4(t, macID)
	requireCodexOfficialUUIDv4(t, winID)
	requireCodexOfficialUUIDv4(t, linuxID)
	require.NotEqual(t, macID, winID)
	require.NotEqual(t, macID, linuxID)
	require.NotEqual(t, winID, linuxID)
	require.Equal(t, macID, codexAccountOSInstallationID(accWithDevice, codexOSBucketMac))
	require.Equal(t, winID, codexAccountOSInstallationID(accWithDevice, codexOSBucketWindows))
	require.Equal(t, linuxID, codexAccountOSInstallationID(accWithDevice, codexOSBucketLinux))

	// 3. 不同账号在同一 OS 桶下保持隔离（failover 不共享）
	otherAcc := &Account{
		ID:          102,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "acct-os-102"},
	}
	require.NotEqual(t, macID, codexAccountOSInstallationID(otherAcc, codexOSBucketMac))
	require.NotEqual(t, winID, codexAccountOSInstallationID(otherAcc, codexOSBucketWindows))
	require.NotEqual(t, linuxID, codexAccountOSInstallationID(otherAcc, codexOSBucketLinux))
}

func TestCodexInstallationIDAccountOSConstant_AllThreeCarriersAndMultiUser(t *testing.T) {
	acc := &Account{
		ID:          201,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "acct-os-201"},
	}
	expectedMac := codexAccountOSInstallationID(acc, codexOSBucketMac)
	expectedWin := codexAccountOSInstallationID(acc, codexOSBucketWindows)
	requireCodexOfficialUUIDv4(t, expectedMac)
	requireCodexOfficialUUIDv4(t, expectedWin)
	require.NotEqual(t, expectedMac, expectedWin)

	// 不同 apiKeyID、不同客户端传入 installation_id，在同一 (account, mac) 下必须三载体完全一致
	for _, tc := range []struct {
		apiKeyID      int64
		clientInstall string
		clientSession string
	}{
		{apiKeyID: 1001, clientInstall: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", clientSession: "019d7000-0000-7000-8000-000000000001"},
		{apiKeyID: 2002, clientInstall: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", clientSession: "019d7000-0000-7000-8000-000000000002"},
	} {
		h := make(http.Header)
		h.Set("x-codex-installation-id", tc.clientInstall)
		h.Set("session_id", tc.clientSession)
		h.Set("x-codex-turn-metadata", `{"installation_id":"`+tc.clientInstall+`","session_id":"`+tc.clientSession+`","sandbox":"seatbelt"}`)
		applyCodexAccountIdentityHeadersForOS(h, acc, tc.apiKeyID, codexOSBucketMac)
		require.Equal(t, expectedMac, h.Get("x-codex-installation-id"))
		var hdrMeta map[string]any
		require.NoError(t, json.Unmarshal([]byte(h.Get("x-codex-turn-metadata")), &hdrMeta))
		require.Equal(t, expectedMac, hdrMeta["installation_id"])
		require.Equal(t, "seatbelt", hdrMeta["sandbox"])

		body := []byte(`{"model":"gpt-5.6-sol","client_metadata":{"x-codex-installation-id":"` + tc.clientInstall + `","x-codex-turn-metadata":"{\"installation_id\":\"` + tc.clientInstall + `\",\"session_id\":\"` + tc.clientSession + `\"}"}}`)
		updated, changed, err := applyCodexAccountIdentityClientMetadataRawForOS(body, acc, tc.apiKeyID, tc.clientSession, codexOSBucketMac)
		require.NoError(t, err)
		require.True(t, changed)
		require.Equal(t, expectedMac, gjson.GetBytes(updated, "client_metadata.x-codex-installation-id").String())
		var bodyMeta map[string]any
		require.NoError(t, json.Unmarshal([]byte(gjson.GetBytes(updated, "client_metadata.x-codex-turn-metadata").String()), &bodyMeta))
		require.Equal(t, expectedMac, bodyMeta["installation_id"])
	}

	// Memory 类 turn metadata 本身不含 installation_id 时，不应强行塞入 installation_id
	memHeaders := make(http.Header)
	memHeaders.Set("x-codex-turn-metadata", `{"turn_id":"019d7000-0000-7000-8000-000000000099","sandbox":"none"}`)
	applyCodexAccountIdentityHeadersForOS(memHeaders, acc, 1001, codexOSBucketMac)
	var memMeta map[string]any
	require.NoError(t, json.Unmarshal([]byte(memHeaders.Get("x-codex-turn-metadata")), &memMeta))
	_, hasInstall := memMeta["installation_id"]
	require.False(t, hasInstall, "memory turn metadata without installation_id should not inject one")
}

func TestCodexInstallationIDAccountOSConstant_ConsistentAcrossFingerprintModesAndEnforcement(t *testing.T) {
	seed := uuid.NewString()
	baseAccount := func(mode string) *Account {
		return &Account{
			ID:          301,
			Platform:    PlatformOpenAI,
			Type:        AccountTypeOAuth,
			Credentials: map[string]any{"chatgpt_account_id": "acct-os-301"},
			Extra: map[string]any{
				codexFingerprintModeExtraKey: mode,
				codexFingerprintSeedExtraKey: seed,
			},
		}
	}

	for _, bucket := range []string{codexOSBucketMac, codexOSBucketWindows, codexOSBucketLinux} {
		offID := codexAccountOSInstallationID(baseAccount("off"), bucket)
		requireCodexOfficialUUIDv4(t, offID)
		for _, mode := range []string{"device", "session", "full"} {
			ids := resolveCodexFingerprintIDsForOS(baseAccount(mode), "client-sess-1", codexFingerprintMode(mode), bucket)
			require.NotNil(t, ids)
			require.Equal(t, offID, ids.installationID, "mode=%s bucket=%s must match off mode installation_id", mode, bucket)
		}
	}

	// 校验 codexIdentityEnforcement 开关对 OS 分桶的影响：关闭时跟随合法客户端 UA，开启时与强写规范 UA 对齐
	prevEnforce := codexIdentityEnforcement.Load()
	defer codexIdentityEnforcement.Store(prevEnforce)

	macHeaders := make(http.Header)
	macHeaders.Set("User-Agent", "codex_cli_rs/0.118.0 (Mac OS 15.4.0; arm64) Apple_Terminal")
	winHeaders := make(http.Header)
	winHeaders.Set("User-Agent", "codex_cli_rs/0.118.0 (Windows 11; x86_64) WindowsTerminal")

	codexIdentityEnforcement.Store(false)
	require.Equal(t, codexOSBucketMac, resolveCodexOSBucket(macHeaders, baseAccount("off"), false))
	require.Equal(t, codexOSBucketWindows, resolveCodexOSBucket(winHeaders, baseAccount("off"), false))

	codexIdentityEnforcement.Store(true)
	canonicalBucket := classifyCodexUAOSBucket(CodexCanonicalUserAgent())
	require.Equal(t, canonicalBucket, resolveCodexOSBucket(macHeaders, baseAccount("off"), false))
	require.Equal(t, canonicalBucket, resolveCodexOSBucket(winHeaders, baseAccount("off"), false))
}
