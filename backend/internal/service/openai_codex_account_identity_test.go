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
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

type codexAccountIdentityRepoStub struct {
	AccountRepository
	account *Account
}

func (s *codexAccountIdentityRepoStub) GetByID(_ context.Context, _ int64) (*Account, error) {
	return s.account, nil
}

func TestCodexRequestBodyIdentityNamespaceIsStablePerOAuthAccount(t *testing.T) {
	body := []byte(`{"model":"gpt-5.6-codex","prompt_cache_key":"client-session","client_metadata":{"x-codex-installation-id":"client-installation","session_id":"client-session","thread_id":"client-thread","x-codex-window-id":"client-window","x-codex-turn-metadata":"{\"installation_id\":\"client-installation\",\"session_id\":\"client-session\",\"thread_id\":\"client-thread\",\"turn_id\":\"client-turn\",\"window_id\":\"client-window\"}"}}`)
	account11 := &Account{ID: 11, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "chatgpt-account-11"}}
	account19 := &Account{ID: 19, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "chatgpt-account-19"}}

	first, changed, err := applyCodexAccountIdentityClientMetadataRaw(body, account11, 77, "")
	require.NoError(t, err)
	require.True(t, changed)
	firstAgain, changed, err := applyCodexAccountIdentityClientMetadataRaw(body, account11, 77, "")
	require.NoError(t, err)
	require.True(t, changed)
	second, changed, err := applyCodexAccountIdentityClientMetadataRaw(body, account19, 77, "")
	require.NoError(t, err)
	require.True(t, changed)
	require.JSONEq(t, string(first), string(firstAgain))

	paths := []string{
		"prompt_cache_key",
		"client_metadata.x-codex-installation-id",
		"client_metadata.session_id",
		"client_metadata.thread_id",
		"client_metadata.x-codex-window-id",
	}
	for _, path := range paths {
		require.NotEqual(t, gjson.GetBytes(body, path).String(), gjson.GetBytes(first, path).String(), path)
		require.NotEqual(t, gjson.GetBytes(first, path).String(), gjson.GetBytes(second, path).String(), path)
	}
	require.Equal(t, gjson.GetBytes(first, "prompt_cache_key").String(), gjson.GetBytes(first, "client_metadata.session_id").String())

	var embeddedFirst map[string]any
	var embeddedSecond map[string]any
	require.NoError(t, json.Unmarshal([]byte(gjson.GetBytes(first, "client_metadata.x-codex-turn-metadata").String()), &embeddedFirst))
	require.NoError(t, json.Unmarshal([]byte(gjson.GetBytes(second, "client_metadata.x-codex-turn-metadata").String()), &embeddedSecond))
	for _, field := range []string{"installation_id", "session_id", "thread_id", "turn_id", "window_id"} {
		require.NotEqual(t, embeddedFirst[field], embeddedSecond[field], field)
	}
}

func TestCodexAccountIdentityNamespaceUsesStableCredentialSource(t *testing.T) {
	firstRow := &Account{ID: 8, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "shared-upstream-account"}}
	secondRow := &Account{ID: 19, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "shared-upstream-account"}}
	require.Equal(t, codexAccountIdentityNamespace(firstRow), codexAccountIdentityNamespace(secondRow))

	firstUser := &Account{ID: 20, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "team-account", "chatgpt_user_id": "user-1"}}
	sameUser := &Account{ID: 21, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "team-account", "chatgpt_user_id": "user-1"}}
	secondUser := &Account{ID: 22, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "team-account", "chatgpt_user_id": "user-2"}}
	require.Equal(t, codexAccountIdentityNamespace(firstUser), codexAccountIdentityNamespace(sameUser))
	require.NotEqual(t, codexAccountIdentityNamespace(firstUser), codexAccountIdentityNamespace(secondUser))

	seed := "11111111-1111-4111-8111-111111111111"
	seeded := &Account{ID: 11, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Extra: map[string]any{codexFingerprintSeedExtraKey: seed}}
	require.Equal(t, "seed:"+seed, codexAccountIdentityNamespace(seeded))

	// Local row IDs repeat across independent deployments, so they are not a
	// safe fallback for upstream identity.
	require.Empty(t, codexAccountIdentityNamespace(&Account{ID: 11, Platform: PlatformOpenAI, Type: AccountTypeOAuth}))

	setupTokenA := &Account{ID: 30, Platform: PlatformOpenAI, Type: AccountTypeSetupToken, Credentials: map[string]any{"access_token": "setup-token-a"}}
	setupTokenADuplicate := &Account{ID: 31, Platform: PlatformOpenAI, Type: AccountTypeSetupToken, Credentials: map[string]any{"access_token": "setup-token-a"}}
	setupTokenB := &Account{ID: 32, Platform: PlatformOpenAI, Type: AccountTypeSetupToken, Credentials: map[string]any{"access_token": "setup-token-b"}}
	setupNamespace := codexAccountIdentityNamespace(setupTokenA)
	require.NotEmpty(t, setupNamespace)
	require.NotContains(t, setupNamespace, "setup-token-a")
	require.Equal(t, setupNamespace, codexAccountIdentityNamespace(setupTokenADuplicate))
	require.NotEqual(t, setupNamespace, codexAccountIdentityNamespace(setupTokenB))
}

func TestCodexAccountIdentitySourceResolvesShadowAndOverwritesFailoverContext(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)

	parentID := int64(11)
	parent := &Account{ID: parentID, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{
		"chatgpt_account_id": "team-account",
		"chatgpt_user_id":    "user-1",
	}}
	shadow := &Account{ID: 111, ParentAccountID: &parentID, Platform: PlatformOpenAI, Type: AccountTypeOAuth}
	service := &OpenAIGatewayService{accountRepo: &codexAccountIdentityRepoStub{account: parent}}

	resolved, err := service.prepareCodexAccountIdentitySource(context.Background(), c, shadow)
	require.NoError(t, err)
	require.Same(t, parent, resolved)
	require.Same(t, parent, codexAccountIdentitySource(c, shadow))

	req, err := service.buildUpstreamRequest(
		context.Background(), c, shadow,
		[]byte(`{"model":"gpt-5.6-codex","stream":true,"prompt_cache_key":"client-session"}`),
		"token", true, "client-session", true,
	)
	require.NoError(t, err)
	wantSession := scopeCodexAccountIdentityValue(parent, 0, "session", "client-session")
	require.Empty(t, req.Header.Get("session_id"))
	require.Empty(t, req.Header.Get("conversation_id"))
	require.Equal(t, wantSession, req.Header.Get("session-id"))
	require.Equal(t, wantSession, req.Header.Get("thread-id"))
	require.Equal(t, wantSession, req.Header.Get("x-client-request-id"))

	next := &Account{ID: 19, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{
		"chatgpt_account_id": "other-account",
		"chatgpt_user_id":    "user-2",
	}}
	resolved, err = service.prepareCodexAccountIdentitySource(context.Background(), c, next)
	require.NoError(t, err)
	require.Same(t, next, resolved)
	require.Same(t, next, codexAccountIdentitySource(c, shadow))
}

func TestBuildOpenAIWSHeadersNamespacesCodexIdentityByOAuthAccount(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
	c.Set("api_key_id", int64(77))
	c.Request.Header.Set("x-codex-installation-id", "client-installation")
	c.Request.Header.Set("thread-id", "client-thread")
	c.Request.Header.Set("x-codex-window-id", "client-window")
	c.Request.Header.Set("x-client-request-id", "client-request")

	account11 := &Account{ID: 11, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "chatgpt-account-11"}}
	account19 := &Account{ID: 19, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "chatgpt-account-19"}}
	service := &OpenAIGatewayService{}
	build := func(account *Account) http.Header {
		headers, _, err := service.buildOpenAIWSHeaders(
			context.Background(), c, account, "token",
			OpenAIWSProtocolDecision{Transport: OpenAIUpstreamTransportResponsesWebsocketV2},
			true, "", "", "client-session", "", "",
		)
		require.NoError(t, err)
		return headers
	}

	first := build(account11)
	firstAgain := build(account11)
	second := build(account19)
	require.Empty(t, first.Get("session_id"))
	require.Empty(t, first.Get("conversation_id"))
	for _, header := range []string{"session-id", "x-codex-installation-id", "thread-id", "x-codex-window-id", "x-client-request-id"} {
		require.NotEmpty(t, first.Get(header), header)
		require.Equal(t, first.Get(header), firstAgain.Get(header), header)
		require.NotEqual(t, first.Get(header), second.Get(header), header)
	}

	httpRequest, err := service.buildUpstreamRequest(
		context.Background(), c, account11,
		[]byte(`{"model":"gpt-5.6-codex","stream":true,"prompt_cache_key":"client-session"}`),
		"token", true, "client-session", true,
	)
	require.NoError(t, err)
	require.Empty(t, httpRequest.Header.Get("session_id"))
	require.Empty(t, httpRequest.Header.Get("conversation_id"))
	for _, header := range []string{"session-id", "thread-id", "x-client-request-id"} {
		require.Equal(t, httpRequest.Header.Get(header), first.Get(header), "HTTP and WS must derive the same %s from the raw client key", header)
	}
}

func TestBuildUpstreamRequestNamespacesCodexIdentityByOAuthAccount(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &OpenAIGatewayService{}
	body := []byte(`{"model":"gpt-5.6-codex","stream":true,"prompt_cache_key":"client-session"}`)

	build := func(accountID int64, chatgptAccountID string) http.Header {
		t.Helper()
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
		c.Set("api_key", &APIKey{ID: 77})
		c.Request.Header.Set("User-Agent", "codex_cli_rs/0.144.0")
		c.Request.Header.Set("x-codex-installation-id", "client-installation")
		c.Request.Header.Set("x-codex-window-id", "client-window")
		c.Request.Header.Set("session-id", "client-session")
		c.Request.Header.Set("thread-id", "client-thread")
		c.Request.Header.Set("x-client-request-id", "client-request")
		c.Request.Header.Set("x-codex-turn-metadata", `{"installation_id":"client-installation","session_id":"client-session","thread_id":"client-thread","turn_id":"client-turn","window_id":"client-window"}`)

		account := &Account{
			ID:       accountID,
			Platform: PlatformOpenAI,
			Type:     AccountTypeOAuth,
			Credentials: map[string]any{
				"chatgpt_account_id": chatgptAccountID,
			},
		}
		req, err := svc.buildUpstreamRequest(
			context.Background(), c, account, body, "oauth-token", true, "client-session", true,
		)
		require.NoError(t, err)
		return req.Header
	}

	first := build(11, "chatgpt-account-11")
	firstAgain := build(11, "chatgpt-account-11")
	second := build(19, "chatgpt-account-19")

	for _, legacy := range []string{"session_id", "conversation_id"} {
		require.Empty(t, first.Get(legacy), "OAuth HTTP must not emit legacy %s", legacy)
		require.Empty(t, second.Get(legacy), "OAuth HTTP must not emit legacy %s", legacy)
	}
	identityHeaders := []string{
		"x-codex-installation-id",
		"x-codex-window-id",
		"session-id",
		"thread-id",
		"x-client-request-id",
		"x-codex-turn-metadata",
	}
	for _, header := range identityHeaders {
		require.NotEmpty(t, first.Get(header), header)
		require.Equal(t, first.Get(header), firstAgain.Get(header), "same account must retain stable identity: %s", header)
		require.NotEqual(t, first.Get(header), second.Get(header), "account failover must rotate upstream identity: %s", header)
	}
}

// An ephemeral Codex fork, such as thread/sample, names itself in
// client_metadata.session_id but keeps its parent's session-id header and
// prompt_cache_key. Upstream, the fork must keep the parent's cache key.
func TestCodexForkKeepsParentPromptCacheKeyUpstream(t *testing.T) {
	for _, passthrough := range []bool{false, true} {
		t.Run(map[bool]string{false: "transformed", true: "passthrough"}[passthrough], func(t *testing.T) {
			gin.SetMode(gin.TestMode)
			forward := func(promptCacheKey, bodySessionID string) (http.Header, []byte) {
				t.Helper()
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(nil))
				c.Request.Header.Set("User-Agent", "codex_cli_rs/0.167.0")
				c.Request.Header.Set("originator", "codex_cli_rs")
				c.Request.Header.Set("session-id", "parent-session")
				body := []byte(`{"model":"gpt-5.6-sol","stream":false,"input":[{"type":"message","role":"user","content":"hi"}]}`)
				body, err := sjson.SetBytes(body, "prompt_cache_key", promptCacheKey)
				require.NoError(t, err)
				body, err = sjson.SetBytes(body, "client_metadata.session_id", bodySessionID)
				require.NoError(t, err)

				upstream := &httpUpstreamRecorder{resp: &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/event-stream"}, "x-request-id": []string{"rid"}},
					Body:       io.NopCloser(strings.NewReader("data: [DONE]\n\n")),
				}}
				svc := &OpenAIGatewayService{
					cfg:           &config.Config{},
					httpUpstream:  upstream,
					toolCorrector: NewCodexToolCorrector(),
				}
				account := newTestOAuthAccount(4501, map[string]any{"openai_oauth_passthrough": passthrough})
				account.Status = StatusActive
				account.Schedulable = true
				account.Concurrency = 1
				account.Credentials = map[string]any{"access_token": "oauth-token", "chatgpt_account_id": "chatgpt-acc"}

				_, err = svc.Forward(context.Background(), c, account, body)
				require.NoError(t, err)
				require.NotNil(t, upstream.lastReq)
				return upstream.lastReq.Header, upstream.lastBody
			}

			parentHeader, parentBody := forward("parent-session", "parent-session")
			parentKey := gjson.GetBytes(parentBody, "prompt_cache_key").String()
			require.NotEqual(t, "parent-session", parentKey, "the key is account-scoped")
			require.Equal(t, gjson.GetBytes(parentBody, "client_metadata.session_id").String(), parentKey)

			forkHeader, forkBody := forward("parent-session", "fork-session")
			require.Equal(t, parentKey, gjson.GetBytes(forkBody, "prompt_cache_key").String(),
				"a fork keeps its parent's upstream cache key")
			require.Empty(t, parentHeader.Get("session_id"))
			require.Empty(t, forkHeader.Get("session_id"))
			require.Equal(t, parentKey, parentHeader.Get("session-id"))
			require.Equal(t, parentHeader.Get("session-id"), forkHeader.Get("session-id"))
			require.NotEqual(t,
				gjson.GetBytes(parentBody, "client_metadata.session_id").String(),
				gjson.GetBytes(forkBody, "client_metadata.session_id").String(),
				"the fork keeps its own session identity",
			)

			_, customBody := forward("caller-cache-key", "parent-session")
			require.NotEqual(t, parentKey, gjson.GetBytes(customBody, "prompt_cache_key").String(),
				"a caller-chosen key keeps its own namespace")
		})
	}
}

func makeTestUUIDv7(t *testing.T, tsMs int64, randSeed byte) string {
	t.Helper()
	var b [16]byte
	b[0] = byte(tsMs >> 40)
	b[1] = byte(tsMs >> 32)
	b[2] = byte(tsMs >> 24)
	b[3] = byte(tsMs >> 16)
	b[4] = byte(tsMs >> 8)
	b[5] = byte(tsMs)
	for i := 6; i < 16; i++ {
		b[i] = randSeed + byte(i)
	}
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	u, err := uuid.FromBytes(b[:])
	require.NoError(t, err)
	require.Equal(t, uuid.Version(7), u.Version())
	return u.String()
}

func extractUUIDv7TimestampMs(t *testing.T, raw string) int64 {
	t.Helper()
	u, err := uuid.Parse(raw)
	require.NoError(t, err)
	require.Equal(t, uuid.Version(7), u.Version())
	require.Equal(t, uuid.RFC4122, u.Variant())
	return int64(u[0])<<40 | int64(u[1])<<32 | int64(u[2])<<24 | int64(u[3])<<16 | int64(u[4])<<8 | int64(u[5])
}

func TestCodexOutboundPR1RootSessionSubagentAndBackfillParity(t *testing.T) {
	gin.SetMode(gin.TestMode)
	account := &Account{
		ID:          501,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Concurrency: 1,
		Credentials: map[string]any{"access_token": "oauth-token", "chatgpt_account_id": "chatgpt-pr1"},
	}
	svc := &OpenAIGatewayService{cfg: &config.Config{}, toolCorrector: NewCodexToolCorrector()}

	rootID := makeTestUUIDv7(t, 1775000000100, 0x11)
	subThreadID := makeTestUUIDv7(t, 1775000005200, 0x22)

	t.Run("root session parity across HTTP, passthrough, and WS", func(t *testing.T) {
		newCtx := func() *gin.Context {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			c.Request.Header.Set("User-Agent", "codex_cli_rs/0.172.0")
			c.Request.Header.Set("session-id", rootID)
			c.Request.Header.Set("thread-id", rootID)
			c.Request.Header.Set("session_id", "legacy-16-hex")
			c.Request.Header.Set("conversation_id", "legacy-conv")
			return c
		}
		body := []byte(`{"model":"gpt-5.4","stream":true,"prompt_cache_key":"` + rootID + `","client_metadata":{"session_id":"` + rootID + `","thread_id":"` + rootID + `"}}`)
		scopedBody, changed, err := applyCodexAccountIdentityClientMetadataRaw(body, account, 0, "")
		require.NoError(t, err)
		require.True(t, changed)

		httpReq, err := svc.buildUpstreamRequest(context.Background(), newCtx(), account, scopedBody, "oauth-token", true, rootID, true)
		require.NoError(t, err)
		ptReq, err := svc.buildUpstreamRequestOpenAIPassthrough(context.Background(), newCtx(), account, scopedBody, "oauth-token")
		require.NoError(t, err)
		wsHeaders, _, err := svc.buildOpenAIWSHeaders(context.Background(), newCtx(), account, "oauth-token", OpenAIWSProtocolDecision{Transport: OpenAIUpstreamTransportResponsesWebsocketV2}, true, "", "", rootID, "", "")
		require.NoError(t, err)

		want := gjson.GetBytes(scopedBody, "prompt_cache_key").String()
		require.NotEqual(t, rootID, want)
		require.Equal(t, want, gjson.GetBytes(scopedBody, "client_metadata.session_id").String())
		require.Equal(t, want, gjson.GetBytes(scopedBody, "client_metadata.thread_id").String())

		for _, hdr := range []http.Header{httpReq.Header, ptReq.Header, wsHeaders} {
			require.Empty(t, hdr.Get("session_id"))
			require.Empty(t, hdr.Get("conversation_id"))
			require.Equal(t, want, hdr.Get("session-id"))
			require.Equal(t, want, hdr.Get("thread-id"))
			// Missing x-client-request-id must be backfilled from thread-id.
			require.Equal(t, want, hdr.Get("x-client-request-id"))
		}
	})

	t.Run("subagent preserves distinct thread-id and x-codex-parent-thread-id across HTTP, passthrough, and WS", func(t *testing.T) {
		newSubCtx := func() *gin.Context {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			c.Request.Header.Set("User-Agent", "codex_cli_rs/0.172.0")
			c.Request.Header.Set("session-id", rootID)
			c.Request.Header.Set("thread-id", subThreadID)
			c.Request.Header.Set("x-codex-parent-thread-id", rootID)
			return c
		}
		body := []byte(`{"model":"gpt-5.4","stream":true}`)
		httpReq, err := svc.buildUpstreamRequest(context.Background(), newSubCtx(), account, body, "oauth-token", true, rootID, true)
		require.NoError(t, err)
		ptReq, err := svc.buildUpstreamRequestOpenAIPassthrough(context.Background(), newSubCtx(), account, body, "oauth-token")
		require.NoError(t, err)
		wsHeaders, _, err := svc.buildOpenAIWSHeaders(context.Background(), newSubCtx(), account, "oauth-token", OpenAIWSProtocolDecision{Transport: OpenAIUpstreamTransportResponsesWebsocketV2}, true, "", "", rootID, "", "")
		require.NoError(t, err)

		for _, hdr := range []http.Header{httpReq.Header, ptReq.Header, wsHeaders} {
			require.NotEmpty(t, hdr.Get("x-codex-parent-thread-id"))
			require.NotEqual(t, hdr.Get("session-id"), hdr.Get("thread-id"))
			require.Equal(t, hdr.Get("thread-id"), hdr.Get("x-client-request-id"))
			require.Equal(t, hdr.Get("session-id"), hdr.Get("x-codex-parent-thread-id"))
		}
	})

	t.Run("legacy session_id only backfills session-id consistently across HTTP, passthrough, and WS", func(t *testing.T) {
		newLegacyCtx := func() *gin.Context {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			c.Request.Header.Set("User-Agent", "codex_cli_rs/0.172.0")
			c.Request.Header.Set("session_id", rootID)
			return c
		}
		body := []byte(`{"model":"gpt-5.4","stream":true}`)
		httpReq, err := svc.buildUpstreamRequest(context.Background(), newLegacyCtx(), account, body, "oauth-token", true, "", true)
		require.NoError(t, err)
		ptReq, err := svc.buildUpstreamRequestOpenAIPassthrough(context.Background(), newLegacyCtx(), account, body, "oauth-token")
		require.NoError(t, err)
		wsHeaders, _, err := svc.buildOpenAIWSHeaders(context.Background(), newLegacyCtx(), account, "oauth-token", OpenAIWSProtocolDecision{Transport: OpenAIUpstreamTransportResponsesWebsocketV2}, true, "", "", "", "", "")
		require.NoError(t, err)

		want := scopeCodexAccountIdentityValue(account, 0, "session", rootID)
		for _, hdr := range []http.Header{httpReq.Header, ptReq.Header, wsHeaders} {
			require.Empty(t, hdr.Get("session_id"))
			require.Empty(t, hdr.Get("conversation_id"))
			require.Equal(t, want, hdr.Get("session-id"))
			require.Equal(t, want, hdr.Get("thread-id"))
			require.Equal(t, want, hdr.Get("x-client-request-id"))
		}
	})

	t.Run("compact and non-OAuth paths remain untouched", func(t *testing.T) {
		newInboundWithCodexHeaders := func(path string) *gin.Context {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, path, nil)
			c.Request.Header.Set("session-id", rootID)
			c.Request.Header.Set("thread-id", subThreadID)
			c.Request.Header.Set("x-client-request-id", subThreadID)
			c.Request.Header.Set("x-codex-parent-thread-id", rootID)
			return c
		}

		// OAuth compact (both transformed and passthrough) must NOT forward the 4 new hyphenated headers.
		compactReq, err := svc.buildUpstreamRequest(context.Background(), newInboundWithCodexHeaders("/v1/responses/compact"), account, []byte(`{"model":"gpt-5.4"}`), "oauth-token", false, rootID, true)
		require.NoError(t, err)
		require.Equal(t, isolateOpenAIUpstreamSessionID(0, account, rootID), compactReq.Header.Get("session_id"))

		compactPTCtx := newInboundWithCodexHeaders("/v1/responses/compact")
		compactPTCtx.Request.Header.Set("session_id", rootID)
		compactPTReq, err := svc.buildUpstreamRequestOpenAIPassthrough(context.Background(), compactPTCtx, account, []byte(`{"model":"gpt-5.4","prompt_cache_key":"`+rootID+`"}`), "oauth-token")
		require.NoError(t, err)
		require.Equal(t, isolateOpenAIUpstreamSessionID(0, account, rootID), compactPTReq.Header.Get("session_id"))

		// Non-OAuth API Key HTTP (both transformed and passthrough) must NOT forward the 4 new headers.
		apiKeyAcc := &Account{ID: 502, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Credentials: map[string]any{"api_key": "sk-test"}}
		apiHTTPReq, err := svc.buildUpstreamRequest(context.Background(), newInboundWithCodexHeaders("/v1/responses"), apiKeyAcc, []byte(`{"model":"gpt-5.4"}`), "sk-test", true, rootID, true)
		require.NoError(t, err)
		apiPTReq, err := svc.buildUpstreamRequestOpenAIPassthrough(context.Background(), newInboundWithCodexHeaders("/v1/responses"), apiKeyAcc, []byte(`{"model":"gpt-5.4"}`), "sk-test")
		require.NoError(t, err)

		// OAuth compact paths must NOT forward the 4 new hyphenated session headers.
		for _, hdr := range []http.Header{compactReq.Header, compactPTReq.Header} {
			for _, disallowed := range []string{"session-id", "thread-id", "x-client-request-id", "x-codex-parent-thread-id"} {
				require.Empty(t, hdr.Get(disallowed), "disallowed header %s must not be forwarded", disallowed)
			}
		}
		// S2A-CODEX-008: API Key HTTP paths align with the DSH fingerprint, so the DSH
		// x-client-request-id header is forwarded; OAuth-only hyphenated session headers stay out.
		for _, hdr := range []http.Header{apiHTTPReq.Header, apiPTReq.Header} {
			for _, disallowed := range []string{"session-id", "thread-id", "x-codex-parent-thread-id"} {
				require.Empty(t, hdr.Get(disallowed), "disallowed header %s must not be forwarded", disallowed)
			}
		}

		// Non-OAuth API Key WS keeps legacy session_id and does not forward the newly added x-codex-parent-thread-id.
		// Do not also set session-id: the resolver prefers the hyphen header and would overwrite session_id.
		apiWSCtx, _ := gin.CreateTestContext(httptest.NewRecorder())
		apiWSCtx.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		apiWSCtx.Request.Header.Set("session_id", "raw-api-session")
		apiWSCtx.Request.Header.Set("x-codex-parent-thread-id", rootID)
		apiHeaders, _, err := svc.buildOpenAIWSHeaders(context.Background(), apiWSCtx, apiKeyAcc, "sk-test", OpenAIWSProtocolDecision{Transport: OpenAIUpstreamTransportResponsesWebsocketV2}, true, "", "", "raw-api-session", "", "")
		require.NoError(t, err)
		require.Equal(t, "raw-api-session", apiHeaders.Get("session_id"))
		require.Empty(t, apiHeaders.Get("x-codex-parent-thread-id"))
	})
}

func TestCodexOutboundPR2StatelessUUIDv7SubtractionAndMonotonicity(t *testing.T) {
	accA := &Account{ID: 601, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "chatgpt-pr2-a"}}
	accB := &Account{ID: 602, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "chatgpt-pr2-b"}}

	sessionTs := int64(1775000000000)
	turn1Ts := int64(1775000000001)
	turn2Ts := int64(1775000065536) // crosses 16-bit carry boundary

	rawSession := makeTestUUIDv7(t, sessionTs, 0x01)
	rawTurn1 := makeTestUUIDv7(t, turn1Ts, 0x02)
	rawTurn2 := makeTestUUIDv7(t, turn2Ts, 0x03)

	scopedSessionA := scopeCodexAccountIdentityValue(accA, 0, "session", rawSession)
	scopedTurn1A := scopeCodexAccountIdentityValue(accA, 0, "turn", rawTurn1)
	scopedTurn2A := scopeCodexAccountIdentityValue(accA, 0, "turn", rawTurn2)
	scopedSessionB := scopeCodexAccountIdentityValue(accB, 0, "session", rawSession)

	require.NotEqual(t, rawSession, scopedSessionA)
	require.NotEqual(t, scopedSessionA, scopedSessionB)

	tsSessionA := extractUUIDv7TimestampMs(t, scopedSessionA)
	tsTurn1A := extractUUIDv7TimestampMs(t, scopedTurn1A)
	tsTurn2A := extractUUIDv7TimestampMs(t, scopedTurn2A)
	tsSessionB := extractUUIDv7TimestampMs(t, scopedSessionB)

	// Fixed non-negative subtraction: never pushed into the future, exact delta preserved.
	offsetA := sessionTs - tsSessionA
	require.GreaterOrEqual(t, offsetA, int64(0))
	require.Less(t, offsetA, codexAccountIdentityMaxTimestampOffsetMs)
	require.Equal(t, offsetA, turn1Ts-tsTurn1A)
	require.Equal(t, offsetA, turn2Ts-tsTurn2A)
	require.LessOrEqual(t, tsSessionA, tsTurn1A)
	require.LessOrEqual(t, tsTurn1A, tsTurn2A)
	require.NotEqual(t, offsetA, sessionTs-tsSessionB)

	// Non-UUIDv7 input falls back to deterministic stable hashed UUIDv7.
	nonV7First := scopeCodexAccountIdentityValue(accA, 0, "session", "legacy-non-uuid-key")
	nonV7Again := scopeCodexAccountIdentityValue(accA, 0, "session", "legacy-non-uuid-key")
	require.Equal(t, nonV7First, nonV7Again)
	_ = extractUUIDv7TimestampMs(t, nonV7First)
}

func TestCodexOutboundPR2InstallationV4WindowSuffixAndTurnStartedAt(t *testing.T) {
	acc := &Account{ID: 701, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "chatgpt-pr2-detail"}}

	// installation_id must remain UUIDv4.
	installOut := scopeCodexAccountIdentityValue(acc, 0, "installation", "11111111-1111-4111-8111-111111111111")
	installUUID, err := uuid.Parse(installOut)
	require.NoError(t, err)
	require.Equal(t, uuid.Version(4), installUUID.Version())
	require.Equal(t, uuid.RFC4122, installUUID.Variant())

	// window_id: bare UUIDv7 maps whole; suffixed UUID preserves exact suffix and maps prefix in session domain.
	rawThread := makeTestUUIDv7(t, 1775000100000, 0x33)
	wantThread := scopeCodexAccountIdentityValue(acc, 0, "session", rawThread)

	bareWin := scopeCodexAccountIdentityValue(acc, 0, "window", rawThread)
	_ = extractUUIDv7TimestampMs(t, bareWin)
	require.NotEqual(t, rawThread, bareWin)

	require.Equal(t, wantThread+":0", scopeCodexAccountIdentityValue(acc, 0, "window", rawThread+":0"))
	require.Equal(t, wantThread+":12", scopeCodexAccountIdentityValue(acc, 0, "window", rawThread+":12"))
	require.Equal(t, wantThread+"_alloc1", scopeCodexAccountIdentityValue(acc, 0, "window", rawThread+"_alloc1"))

	// Non-UUID-prefixed window_id with colon suffix also preserves its suffix.
	wantLegacyPrefix := scopeCodexAccountIdentityValue(acc, 0, "session", "client-thread")
	require.Equal(t, wantLegacyPrefix+":0", scopeCodexAccountIdentityValue(acc, 0, "window", "client-thread:0"))
	require.Equal(t, wantLegacyPrefix+":7", scopeCodexAccountIdentityValue(acc, 0, "window", "client-thread:7"))

	// Fingerprint convergence emits UUIDv7 for session/thread while keeping installation_id UUIDv4,
	// and never injects legacy underscore session_id headers on normal /responses requests.
	for _, mode := range []codexFingerprintMode{codexFingerprintSession, codexFingerprintFull} {
		fpAcc := newTestOAuthAccount(702, map[string]any{codexFingerprintModeExtraKey: string(mode)})
		fpIDs := resolveCodexFingerprintIDs(fpAcc, rawThread, mode)
		require.NotNil(t, fpIDs)
		fpInstall, err := uuid.Parse(fpIDs.installationID)
		require.NoError(t, err)
		require.Equal(t, uuid.Version(4), fpInstall.Version())
		_ = extractUUIDv7TimestampMs(t, fpIDs.sessionID)
		_ = extractUUIDv7TimestampMs(t, fpIDs.threadID)
		_ = extractUUIDv7TimestampMs(t, fpIDs.turnID)

		normalHeaders := http.Header{}
		applyCodexFingerprintHeaders(normalHeaders, fpIDs)
		require.Empty(t, normalHeaders.Get("session_id"), "mode=%s must not inject underscore session_id", mode)
		require.Equal(t, fpIDs.sessionID, normalHeaders.Get("session-id"))
		require.Equal(t, fpIDs.threadID, normalHeaders.Get("thread-id"))
		require.Equal(t, fpIDs.threadID, normalHeaders.Get("x-client-request-id"))

		compactProbeHeaders := make(http.Header)
		compactProbeHeaders.Set("Session_ID", "probe-session")
		applyCodexFingerprintHeaders(compactProbeHeaders, fpIDs)
		require.Equal(t, fpIDs.sessionID, compactProbeHeaders.Get("session_id"), "mode=%s preserves pre-existing compact session_id", mode)
	}

	// turn_started_at_unix_ms must NOT be shifted.
	rawTurn := makeTestUUIDv7(t, 1775000100500, 0x44)
	const turnStartedAt int64 = 1775000100999
	body := []byte(`{"model":"gpt-5.4","prompt_cache_key":"` + rawThread + `","client_metadata":{"session_id":"` + rawThread + `","thread_id":"` + rawThread + `","x-codex-window-id":"` + rawThread + `:0","x-codex-turn-metadata":"{\"installation_id\":\"11111111-1111-4111-8111-111111111111\",\"session_id\":\"` + rawThread + `\",\"thread_id\":\"` + rawThread + `\",\"turn_id\":\"` + rawTurn + `\",\"window_id\":\"` + rawThread + `:0\",\"turn_started_at_unix_ms\":1775000100999}"}}`)
	scopedBody, changed, err := applyCodexAccountIdentityClientMetadataRaw(body, acc, 0, "")
	require.NoError(t, err)
	require.True(t, changed)
	meta := gjson.GetBytes(scopedBody, "client_metadata.x-codex-turn-metadata").String()
	require.Equal(t, turnStartedAt, gjson.Get(meta, "turn_started_at_unix_ms").Int())
	require.Equal(t, wantThread+":0", gjson.Get(meta, "window_id").String())
	require.Equal(t, installOut, gjson.Get(meta, "installation_id").String())
}

func TestCodexWindowIDSuffixSanitizationAndFallbackControlChars(t *testing.T) {
	acc := &Account{ID: 703, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "chatgpt-window-sanitize"}}
	rawThread := makeTestUUIDv7(t, 1775000200000, 0x55)

	// Free-text seed containing a colon before a newline and trailing ":0" must split at the last colon
	// and never leak prompt text or control characters into X-Codex-Window-Id.
	seedWithColonAndNewline := "openai-images|/v1/images/edits|gpt-image-2||Requirements:\n1. keep face"
	wantSeedThread := scopeCodexAccountIdentityValue(acc, 0, "session", seedWithColonAndNewline)
	scopedWin := scopeCodexAccountIdentityValue(acc, 0, "window", seedWithColonAndNewline+":0")
	require.Equal(t, wantSeedThread+":0", scopedWin)
	require.True(t, isSafeCodexHeaderValue(scopedWin))

	// Non-numeric colon suffix on non-UUID input must not be preserved verbatim.
	scopedFreeText := scopeCodexAccountIdentityValue(acc, 0, "window", "style: cyberpunk\nmore")
	_ = extractUUIDv7TimestampMs(t, scopedFreeText)
	require.NotContains(t, scopedFreeText, "cyberpunk")
	require.True(t, isSafeCodexHeaderValue(scopedFreeText))

	// UUID prefix with unsafe control-character suffix must not preserve the unsafe suffix.
	scopedUnsafeUUIDSuffix := scopeCodexAccountIdentityValue(acc, 0, "window", rawThread+":\nbad")
	_ = extractUUIDv7TimestampMs(t, scopedUnsafeUUIDSuffix)
	require.True(t, isSafeCodexHeaderValue(scopedUnsafeUUIDSuffix))

	// Fallback session headers with control characters must be sanitized even before namespace scoping.
	headers := http.Header{}
	ensureCodexOutboundSessionHeaders(headers, "seed: with\nnewline\rvalue")
	for _, headerName := range []string{"session-id", "thread-id", "x-client-request-id", "x-codex-window-id"} {
		value := headers.Get(headerName)
		require.NotEmpty(t, value, headerName)
		require.True(t, isSafeCodexHeaderValue(value), "%s=%q", headerName, value)
	}
	require.Equal(t, headers.Get("thread-id")+":0", headers.Get("x-codex-window-id"))
}
