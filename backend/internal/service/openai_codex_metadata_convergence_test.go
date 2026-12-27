//go:build unit

package service

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const (
	codexMetadataTestLinuxUA   = "codex_cli_rs/0.180.0 (Ubuntu 24.04.2; x86_64) xterm-256color"
	codexMetadataTestDesktopUA = "Codex Desktop/0.180.0-alpha.5.1 (Mac OS 27.0.1; arm64) xterm-256color (Codex Desktop; 26.1215.41732)"
)

func withCodexIdentityMetadataConvergence(t *testing.T, enabled bool) {
	t.Helper()
	prev := codexIdentityMetadataConvergenceEnabled.Load()
	t.Cleanup(func() { codexIdentityMetadataConvergenceEnabled.Store(prev) })
	SetCodexIdentityMetadataConvergenceEnabled(enabled)
}

func withCodexIdentityEnforcement(t *testing.T, enabled bool) {
	t.Helper()
	prev := codexIdentityEnforcement.Load()
	t.Cleanup(func() { codexIdentityEnforcement.Store(prev) })
	SetCodexIdentityEnforcementEnabled(enabled)
}

func TestCodexIdentityMetadataConvergenceOriginatorAndEmbeddedSandbox(t *testing.T) {
	withCodexIdentityMetadataConvergence(t, true)

	raw := []byte(`{"model":"gpt-5.4","prompt_cache_key":"sess-010","client_metadata":{"originator":"Codex Desktop","session_id":"sess-010","x-codex-installation-id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","x-codex-turn-metadata":"{\"turn_id\":\"turn-1\",\"sandbox\":\"seatbelt\",\"sandbox_mode\":\"workspace-write\",\"agent_name\":\"/root\",\"unknown\":{\"keep\":true}}"}}`)

	updated, changed, err := convergeCodexOutboundIdentityMetadata(raw, "codex_cli_rs", codexMetadataTestLinuxUA)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, "codex_cli_rs", gjson.GetBytes(updated, "client_metadata.originator").String())
	require.Equal(t, "sess-010", gjson.GetBytes(updated, "client_metadata.session_id").String())
	require.Equal(t, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", gjson.GetBytes(updated, "client_metadata.x-codex-installation-id").String())
	require.Equal(t, "gpt-5.4", gjson.GetBytes(updated, "model").String())
	require.Equal(t, "sess-010", gjson.GetBytes(updated, "prompt_cache_key").String())

	turn := gjson.GetBytes(updated, "client_metadata."+openAIWSTurnMetadataHeader).String()
	require.Equal(t, "seccomp", gjson.Get(turn, "sandbox").String())
	require.Equal(t, "workspace-write", gjson.Get(turn, "sandbox_mode").String())
	require.Equal(t, "turn-1", gjson.Get(turn, "turn_id").String())
	require.Equal(t, "/root", gjson.Get(turn, "agent_name").String())
	require.True(t, gjson.Get(turn, "unknown.keep").Bool())

	// Idempotent: a second pass must not change any bytes.
	again, changedAgain, err := convergeCodexOutboundIdentityMetadata(updated, "codex_cli_rs", codexMetadataTestLinuxUA)
	require.NoError(t, err)
	require.False(t, changedAgain)
	require.Equal(t, updated, again)

	// Missing client-provided originator must not be invented.
	noOriginator := []byte(`{"model":"gpt-5.4","client_metadata":{"session_id":"sess-old"}}`)
	same, changedMissing, err := convergeCodexOutboundIdentityMetadata(noOriginator, "codex_cli_rs", codexMetadataTestLinuxUA)
	require.NoError(t, err)
	require.False(t, changedMissing)
	require.Equal(t, noOriginator, same)

	// Already consistent desktop passthrough stays byte-for-byte unchanged.
	consistent := []byte(`{"model":"gpt-5.4","client_metadata":{"originator":"Codex Desktop","x-codex-turn-metadata":"{\"sandbox\":\"seatbelt\",\"sandbox_mode\":\"workspace-write\"}"}}`)
	sameConsistent, changedConsistent, err := convergeCodexOutboundIdentityMetadata(consistent, "Codex Desktop", codexMetadataTestDesktopUA)
	require.NoError(t, err)
	require.False(t, changedConsistent)
	require.Equal(t, consistent, sameConsistent)

	// Non-JSON / non-object bodies are left untouched without error.
	for _, rawBody := range [][]byte{nil, []byte("not-json"), []byte(`["array"]`), []byte(`{"model":"gpt-5.4"}`)} {
		got, c, e := convergeCodexOutboundIdentityMetadata(rawBody, "codex_cli_rs", codexMetadataTestLinuxUA)
		require.NoError(t, e)
		require.False(t, c)
		require.Equal(t, rawBody, got)
	}
}

func TestCodexIdentityMetadataConvergenceSandboxMatrix(t *testing.T) {
	withCodexIdentityMetadataConvergence(t, true)

	cases := []struct {
		name    string
		raw     string
		bucket  string
		want    string
		changed bool
	}{
		{name: "seatbelt to linux seccomp", raw: `{"turn_id":"t","sandbox":"seatbelt","sandbox_mode":"workspace-write"}`, bucket: codexOSBucketLinux, want: "seccomp", changed: true},
		{name: "seccomp to mac seatbelt", raw: `{"turn_id":"t","sandbox":"seccomp"}`, bucket: codexOSBucketMac, want: "seatbelt", changed: true},
		{name: "seatbelt on mac unchanged", raw: `{"turn_id":"t","sandbox":"seatbelt"}`, bucket: codexOSBucketMac, want: "seatbelt", changed: false},
		{name: "seccomp on linux unchanged", raw: `{"turn_id":"t","sandbox":"seccomp"}`, bucket: codexOSBucketLinux, want: "seccomp", changed: false},
		{name: "windows sandbox to linux seccomp", raw: `{"sandbox":"windows_sandbox"}`, bucket: codexOSBucketLinux, want: "seccomp", changed: true},
		{name: "windows mxc to mac seatbelt", raw: `{"sandbox":"windows_mxc"}`, bucket: codexOSBucketMac, want: "seatbelt", changed: true},
		{name: "seatbelt to windows sandbox", raw: `{"sandbox":"seatbelt"}`, bucket: codexOSBucketWindows, want: "windows_sandbox", changed: true},
		{name: "none neutral", raw: `{"sandbox":"none","sandbox_mode":"danger-full-access"}`, bucket: codexOSBucketLinux, want: "none", changed: false},
		{name: "external neutral", raw: `{"sandbox":"external"}`, bucket: codexOSBucketLinux, want: "external", changed: false},
		{name: "unknown tag untouched", raw: `{"sandbox":"custom-sandbox"}`, bucket: codexOSBucketLinux, want: "custom-sandbox", changed: false},
		{name: "non-string sandbox untouched", raw: `{"sandbox":1}`, bucket: codexOSBucketLinux, want: "", changed: false},
		{name: "no sandbox field", raw: `{"turn_id":"t"}`, bucket: codexOSBucketLinux, want: "", changed: false},
		{name: "invalid json", raw: `not-json`, bucket: codexOSBucketLinux, want: "", changed: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, changed := convergeCodexTurnMetadataSandbox(tc.raw, tc.bucket)
			require.Equal(t, tc.changed, changed)
			if tc.changed {
				require.Equal(t, tc.want, gjson.Get(got, "sandbox").String())
			} else {
				require.Equal(t, tc.raw, got)
			}
		})
	}

	// Unknown OS bucket must not guess a platform.
	got, changed := convergeCodexTurnMetadataSandbox(`{"sandbox":"seatbelt"}`, "")
	require.False(t, changed)
	require.Equal(t, `{"sandbox":"seatbelt"}`, got)

	// Changing sandbox must preserve every other field (including sandbox_mode and unknown keys).
	raw := `{"turn_id":"t","sandbox":"seatbelt","sandbox_mode":"workspace-write","agent_name":"/root","unknown":{"n":1}}`
	got, changed = convergeCodexTurnMetadataSandbox(raw, codexOSBucketLinux)
	require.True(t, changed)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(got), &decoded))
	require.Equal(t, "seccomp", decoded["sandbox"])
	require.Equal(t, "workspace-write", decoded["sandbox_mode"])
	require.Equal(t, "t", decoded["turn_id"])
	require.Equal(t, "/root", decoded["agent_name"])
	require.Equal(t, map[string]any{"n": float64(1)}, decoded["unknown"])
}

func TestCodexIdentityMetadataConvergenceHeaderAndHTTPCarriers(t *testing.T) {
	withCodexIdentityMetadataConvergence(t, true)

	// Header keyword classification: linux UA converges seatbelt -> seccomp; desktop mac / unknown UA untouched.
	headers := make(http.Header)
	headers.Set("user-agent", codexMetadataTestLinuxUA)
	headers.Set(openAIWSTurnMetadataHeader, `{"turn_id":"t","sandbox":"seatbelt","sandbox_mode":"workspace-write"}`)
	convergeCodexTurnMetadataHeaderSandbox(headers)
	require.Equal(t, "seccomp", gjson.Get(headers.Get(openAIWSTurnMetadataHeader), "sandbox").String())
	require.Equal(t, "workspace-write", gjson.Get(headers.Get(openAIWSTurnMetadataHeader), "sandbox_mode").String())

	desktopHeaders := make(http.Header)
	desktopHeaders.Set("user-agent", codexMetadataTestDesktopUA)
	desktopHeaders.Set(openAIWSTurnMetadataHeader, `{"sandbox":"seatbelt"}`)
	convergeCodexTurnMetadataHeaderSandbox(desktopHeaders)
	require.Equal(t, `{"sandbox":"seatbelt"}`, desktopHeaders.Get(openAIWSTurnMetadataHeader))

	unknownHeaders := make(http.Header)
	unknownHeaders.Set("user-agent", "custom-agent/1.0")
	unknownHeaders.Set(openAIWSTurnMetadataHeader, `{"sandbox":"seatbelt"}`)
	convergeCodexTurnMetadataHeaderSandbox(unknownHeaders)
	require.Equal(t, `{"sandbox":"seatbelt"}`, unknownHeaders.Get(openAIWSTurnMetadataHeader))

	rawBody := []byte(`{"model":"gpt-5.4","client_metadata":{"originator":"Codex Desktop","x-codex-turn-metadata":"{\"turn_id\":\"t\",\"sandbox\":\"seatbelt\",\"sandbox_mode\":\"workspace-write\"}"}}`)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://chatgpt.com/backend-api/codex/responses", bytes.NewReader(rawBody))
	require.NoError(t, err)
	req.Header.Set("originator", "codex_cli_rs")
	req.Header.Set("user-agent", codexMetadataTestLinuxUA)
	req.Header.Set(openAIWSTurnMetadataHeader, `{"turn_id":"t","sandbox":"seatbelt","sandbox_mode":"workspace-write"}`)

	require.NoError(t, convergeCodexIdentityMetadataIntoHTTPRequest(req))
	require.Equal(t, "seccomp", gjson.Get(req.Header.Get(openAIWSTurnMetadataHeader), "sandbox").String())

	got := syncedBodyFromGetBody(t, req)
	require.Equal(t, "codex_cli_rs", gjson.GetBytes(got, "client_metadata.originator").String())
	require.Equal(t, "seccomp", gjson.Get(gjson.GetBytes(got, "client_metadata."+openAIWSTurnMetadataHeader).String(), "sandbox").String())
	require.Equal(t, int64(len(got)), req.ContentLength)

	readBody, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	require.Equal(t, got, readBody)

	// Repeated convergence is idempotent.
	require.NoError(t, convergeCodexIdentityMetadataIntoHTTPRequest(req))
	require.Equal(t, got, syncedBodyFromGetBody(t, req))
}

func TestCodexIdentityMetadataConvergenceRollbackSwitch(t *testing.T) {
	withCodexIdentityMetadataConvergence(t, false)

	raw := []byte(`{"client_metadata":{"originator":"Codex Desktop","x-codex-turn-metadata":"{\"sandbox\":\"seatbelt\"}"}}`)
	got, changed, err := convergeCodexOutboundIdentityMetadata(raw, "codex_cli_rs", codexMetadataTestLinuxUA)
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, raw, got)

	headers := make(http.Header)
	headers.Set("user-agent", codexMetadataTestLinuxUA)
	headers.Set(openAIWSTurnMetadataHeader, `{"sandbox":"seatbelt"}`)
	convergeCodexTurnMetadataHeaderSandbox(headers)
	require.Equal(t, `{"sandbox":"seatbelt"}`, headers.Get(openAIWSTurnMetadataHeader))

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://chatgpt.com/backend-api/codex/responses", bytes.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set("originator", "codex_cli_rs")
	req.Header.Set("user-agent", codexMetadataTestLinuxUA)
	req.Header.Set(openAIWSTurnMetadataHeader, `{"sandbox":"seatbelt"}`)
	require.NoError(t, convergeCodexIdentityMetadataIntoHTTPRequest(req))
	require.Equal(t, raw, syncedBodyFromGetBody(t, req))
	require.Equal(t, `{"sandbox":"seatbelt"}`, req.Header.Get(openAIWSTurnMetadataHeader))
}

func TestCodexIdentityMetadataConvergenceAcrossHTTPAndWSBuilders(t *testing.T) {
	withCodexIdentityMetadataConvergence(t, true)
	gin.SetMode(gin.TestMode)

	newCtx := func() *gin.Context {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		c.Request.Header.Set("Accept", "application/json")
		c.Request.Header.Set("User-Agent", codexMetadataTestDesktopUA)
		c.Request.Header.Set("originator", "Codex Desktop")
		c.Request.Header.Set(openAIWSTurnMetadataHeader, `{"turn_id":"turn-1","sandbox":"seatbelt","sandbox_mode":"workspace-write"}`)
		return c
	}
	account := &Account{
		ID:          9601,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "acct-converge-9601"},
	}
	body := []byte(`{"model":"gpt-5.4","stream":true,"prompt_cache_key":"sess-9601","client_metadata":{"originator":"Codex Desktop","session_id":"sess-9601","x-codex-turn-metadata":"{\"turn_id\":\"turn-1\",\"sandbox\":\"seatbelt\",\"sandbox_mode\":\"workspace-write\"}"}}`)
	svc := &OpenAIGatewayService{cfg: &config.Config{}}

	requireConvergedHTTP := func(t *testing.T, req *http.Request) {
		t.Helper()
		originator := strings.TrimSpace(req.Header.Get("originator"))
		require.Equal(t, "codex_cli_rs", originator)
		require.Contains(t, req.Header.Get("user-agent"), "Ubuntu 24.04.2")
		require.Equal(t, "seccomp", gjson.Get(req.Header.Get(openAIWSTurnMetadataHeader), "sandbox").String())
		got := syncedBodyFromGetBody(t, req)
		require.Equal(t, originator, gjson.GetBytes(got, "client_metadata.originator").String())
		require.Equal(t, "seccomp", gjson.Get(gjson.GetBytes(got, "client_metadata."+openAIWSTurnMetadataHeader).String(), "sandbox").String())
		require.Equal(t, "workspace-write", gjson.Get(gjson.GetBytes(got, "client_metadata."+openAIWSTurnMetadataHeader).String(), "sandbox_mode").String())
	}

	t.Run("enforce-on HTTP forward", func(t *testing.T) {
		withCodexIdentityEnforcement(t, true)
		req, err := svc.buildUpstreamRequest(context.Background(), newCtx(), account, append([]byte(nil), body...), "oauth-token", true, "sess-9601", true)
		require.NoError(t, err)
		requireConvergedHTTP(t, req)
	})

	t.Run("enforce-on HTTP passthrough", func(t *testing.T) {
		withCodexIdentityEnforcement(t, true)
		req, err := svc.buildUpstreamRequestOpenAIPassthrough(context.Background(), newCtx(), account, append([]byte(nil), body...), "oauth-token")
		require.NoError(t, err)
		requireConvergedHTTP(t, req)
	})

	t.Run("enforce-on WS handshake header", func(t *testing.T) {
		withCodexIdentityEnforcement(t, true)
		headers, _, err := svc.buildOpenAIWSHeaders(
			context.Background(),
			newCtx(),
			account,
			"oauth-token",
			OpenAIWSProtocolDecision{Transport: OpenAIUpstreamTransportResponsesWebsocketV2},
			true,
			"",
			`{"turn_id":"turn-1","sandbox":"seatbelt","sandbox_mode":"workspace-write"}`,
			"sess-9601",
			"",
			"",
		)
		require.NoError(t, err)
		require.Equal(t, "codex_cli_rs", headers.Get("originator"))
		require.Contains(t, headers.Get("user-agent"), "Ubuntu 24.04.2")
		require.Equal(t, "seccomp", gjson.Get(headers.Get(openAIWSTurnMetadataHeader), "sandbox").String())
		require.Equal(t, "workspace-write", gjson.Get(headers.Get(openAIWSTurnMetadataHeader), "sandbox_mode").String())
	})

	t.Run("enforce-off desktop passthrough stays consistent and unchanged", func(t *testing.T) {
		withCodexIdentityEnforcement(t, false)
		inbound := append([]byte(nil), body...)
		req, err := svc.buildUpstreamRequest(context.Background(), newCtx(), account, inbound, "oauth-token", true, "sess-9601", true)
		require.NoError(t, err)
		require.Equal(t, "Codex Desktop", req.Header.Get("originator"))
		require.Equal(t, codexMetadataTestDesktopUA, req.Header.Get("user-agent"))
		require.Equal(t, "seatbelt", gjson.Get(req.Header.Get(openAIWSTurnMetadataHeader), "sandbox").String())
		got := syncedBodyFromGetBody(t, req)
		require.Equal(t, "Codex Desktop", gjson.GetBytes(got, "client_metadata.originator").String())
		require.Equal(t, "seatbelt", gjson.Get(gjson.GetBytes(got, "client_metadata."+openAIWSTurnMetadataHeader).String(), "sandbox").String())
		// S2A-CODEX-011 仅重排传输层 JSON 键序以满足 Codex Desktop 线级顺序，enforce-off 的语义内容必须保持不变。
		require.JSONEq(t, string(inbound), string(got))
	})
}

func TestCodexIdentityMetadataConvergenceZeroValueConfigKeepsItEnabled(t *testing.T) {
	var cfg config.Config
	require.False(t, cfg.Gateway.DisableCodexIdentityMetadataConvergence,
		"zero value must keep identity metadata convergence enabled (opt-out switch)")

	prev := codexIdentityMetadataConvergenceEnabled.Load()
	t.Cleanup(func() { codexIdentityMetadataConvergenceEnabled.Store(prev) })
	SetCodexIdentityMetadataConvergenceEnabled(!cfg.Gateway.DisableCodexIdentityMetadataConvergence)
	require.True(t, codexIdentityMetadataConvergenceActive())
}

func TestCodexIdentityMetadataConvergenceMessagesCompatRestore(t *testing.T) {
	withCodexIdentityMetadataConvergence(t, true)
	withCodexIdentityEnforcement(t, true)
	gin.SetMode(gin.TestMode)

	reqBody := []byte(`{"model":"gpt-5.5","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hello"}]}`)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(reqBody))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set("User-Agent", codexMetadataTestDesktopUA)
	c.Request.Header.Set("originator", "Codex Desktop")
	c.Request.Header.Set(openAIWSTurnMetadataHeader, `{"turn_id":"turn-1","sandbox":"seatbelt","sandbox_mode":"workspace-write"}`)

	sse := "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_conv\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":5,\"output_tokens\":2,\"total_tokens\":7}}}\n\n"
	upstream := &httpUpstreamRecorder{resp: &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(sse)),
	}}
	svc := &OpenAIGatewayService{httpUpstream: upstream, cfg: rawChatCompletionsTestConfig()}
	account := &Account{
		ID:          9602,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"access_token": "oauth-token", "chatgpt_account_id": "chatgpt-converge-9602"},
	}
	_, err := svc.ForwardAsAnthropic(context.Background(), c, account, reqBody, "", "")
	require.NoError(t, err)
	require.NotNil(t, upstream.lastReq)
	require.Equal(t, "codex_cli_rs", upstream.lastReq.Header.Get("originator"))
	require.Contains(t, upstream.lastReq.Header.Get("user-agent"), "Ubuntu 24.04.2")
	require.Equal(t, "seccomp", gjson.Get(upstream.lastReq.Header.Get(openAIWSTurnMetadataHeader), "sandbox").String())
	require.Equal(t, "codex_cli_rs", gjson.GetBytes(upstream.lastBody, "client_metadata.originator").String())
}
