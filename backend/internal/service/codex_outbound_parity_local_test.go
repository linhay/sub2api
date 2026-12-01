package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestLocalCodexOutboundIdentityParity(t *testing.T) {
	gin.SetMode(gin.TestMode)
	account := &Account{
		ID:          8801,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Concurrency: 1,
		Credentials: map[string]any{"access_token": "oauth-token", "chatgpt_account_id": "chatgpt-parity"},
	}
	svc := &OpenAIGatewayService{cfg: &config.Config{}, toolCorrector: NewCodexToolCorrector()}

	sessionTS := int64(1775000000100)
	turnTS := int64(1775000001800)
	windowTS := int64(1775000000200)
	sessionID := makeTestUUIDv7(t, sessionTS, 0x11)
	threadID := sessionID
	subThreadID := makeTestUUIDv7(t, sessionTS+900, 0x22)
	turnID := makeTestUUIDv7(t, turnTS, 0x33)
	windowID := makeTestUUIDv7(t, windowTS, 0x44)
	installID := "11111111-1111-4111-8111-111111111111"

	newCtx := func(session, thread, parent string) *gin.Context {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		c.Request.Header.Set("User-Agent", "codex_cli_rs/0.172.0 (Mac OS 15.0.0; arm64) terminal")
		c.Request.Header.Set("originator", "codex_cli_rs")
		c.Request.Header.Set("session-id", session)
		c.Request.Header.Set("thread-id", thread)
		c.Request.Header.Set("x-client-request-id", thread)
		c.Request.Header.Set("x-codex-installation-id", installID)
		c.Request.Header.Set("x-codex-window-id", windowID)
		if parent != "" {
			c.Request.Header.Set("x-codex-parent-thread-id", parent)
		}
		return c
	}
	bodyFor := func(session, thread string) []byte {
		return []byte(`{"model":"gpt-5.4","stream":true,"prompt_cache_key":"` + session + `","client_metadata":{"x-codex-installation-id":"` + installID + `","session_id":"` + session + `","thread_id":"` + thread + `","turn_id":"` + turnID + `","x-codex-window-id":"` + windowID + `","x-codex-turn-metadata":"{\"installation_id\":\"` + installID + `\",\"session_id\":\"` + session + `\",\"thread_id\":\"` + thread + `\",\"turn_id\":\"` + turnID + `\",\"window_id\":\"` + windowID + `\",\"turn_started_at_unix_ms\":1775000001800}"}}`)
	}

	compare := func(t *testing.T, label, rawSession, rawThread, rawParent string) {
		t.Helper()
		c := newCtx(rawSession, rawThread, rawParent)
		body, changed, err := applyCodexAccountIdentityClientMetadataRaw(bodyFor(rawSession, rawThread), account, 0, rawSession)
		require.NoError(t, err)
		require.True(t, changed)
		httpReq, err := svc.buildUpstreamRequest(context.Background(), c, account, body, "oauth-token", true, rawSession, true)
		require.NoError(t, err)
		wsHeaders, _, err := svc.buildOpenAIWSHeaders(context.Background(), newCtx(rawSession, rawThread, rawParent), account, "oauth-token", OpenAIWSProtocolDecision{Transport: OpenAIUpstreamTransportResponsesWebsocketV2}, true, "", "", rawSession, "", "")
		require.NoError(t, err)

		h := httpReq.Header
		metaSession := gjson.GetBytes(body, "client_metadata.session_id").String()
		metaThread := gjson.GetBytes(body, "client_metadata.thread_id").String()
		metaTurn := gjson.GetBytes(body, "client_metadata.turn_id").String()
		metaInstall := gjson.GetBytes(body, "client_metadata.x-codex-installation-id").String()
		metaWindow := gjson.GetBytes(body, "client_metadata.x-codex-window-id").String()
		cacheKey := gjson.GetBytes(body, "prompt_cache_key").String()

		t.Logf("%s HTTP session-id=%s thread-id=%s x-client-request-id=%s", label, h.Get("session-id"), h.Get("thread-id"), h.Get("x-client-request-id"))
		t.Logf("%s HTTP session_id=%q conversation_id=%q originator=%s version=%s beta=%s ua=%s", label, h.Get("session_id"), h.Get("conversation_id"), h.Get("originator"), h.Get("version"), h.Get("OpenAI-Beta"), h.Get("user-agent"))
		t.Logf("%s body session=%s thread=%s turn=%s install=%s window=%s cache=%s", label, metaSession, metaThread, metaTurn, metaInstall, metaWindow, cacheKey)
		t.Logf("%s WS session-id=%s thread-id=%s x-client-request-id=%s parent=%s session_id=%q", label, wsHeaders.Get("session-id"), wsHeaders.Get("thread-id"), wsHeaders.Get("x-client-request-id"), wsHeaders.Get("x-codex-parent-thread-id"), wsHeaders.Get("session_id"))

		requireUUIDVersion(t, h.Get("session-id"), 7)
		requireUUIDVersion(t, h.Get("thread-id"), 7)
		requireUUIDVersion(t, h.Get("x-client-request-id"), 7)
		requireUUIDVersion(t, metaTurn, 7)
		requireUUIDVersion(t, metaInstall, 4)
		require.Equal(t, h.Get("thread-id"), h.Get("x-client-request-id"))
		require.Equal(t, h.Get("session-id"), metaSession)
		require.Equal(t, h.Get("thread-id"), metaThread)
		require.Equal(t, cacheKey, metaSession)
		require.Empty(t, h.Get("session_id"))
		require.Empty(t, h.Get("conversation_id"))
		require.Equal(t, h.Get("session-id"), wsHeaders.Get("session-id"))
		require.Equal(t, h.Get("thread-id"), wsHeaders.Get("thread-id"))
		require.Equal(t, h.Get("x-client-request-id"), wsHeaders.Get("x-client-request-id"))
		require.Empty(t, wsHeaders.Get("session_id"))
		require.NotEqual(t, rawSession, h.Get("session-id"))
		require.GreaterOrEqual(t, uuidV7Millis(t, metaTurn), uuidV7Millis(t, metaSession))
		if rawSession == rawThread {
			require.Equal(t, h.Get("session-id"), h.Get("thread-id"), "root session must keep session-id == thread-id")
		} else {
			require.NotEqual(t, h.Get("session-id"), h.Get("thread-id"))
		}
		if rawParent != "" {
			require.Equal(t, h.Get("session-id"), h.Get("x-codex-parent-thread-id"))
			require.Equal(t, h.Get("x-codex-parent-thread-id"), wsHeaders.Get("x-codex-parent-thread-id"))
		}
	}

	t.Run("root", func(t *testing.T) { compare(t, "root", sessionID, threadID, "") })
	t.Run("subagent", func(t *testing.T) { compare(t, "subagent", sessionID, subThreadID, sessionID) })
}

func requireUUIDVersion(t *testing.T, value string, version byte) {
	t.Helper()
	parsed, err := uuid.Parse(value)
	require.NoError(t, err, value)
	require.Equal(t, uuid.Version(version), parsed.Version(), value)
	require.Equal(t, uuid.RFC4122, parsed.Variant(), value)
}

func uuidV7Millis(t *testing.T, value string) int64 {
	t.Helper()
	parsed, err := uuid.Parse(value)
	require.NoError(t, err)
	return int64(parsed[0])<<40 | int64(parsed[1])<<32 | int64(parsed[2])<<24 | int64(parsed[3])<<16 | int64(parsed[4])<<8 | int64(parsed[5])
}
