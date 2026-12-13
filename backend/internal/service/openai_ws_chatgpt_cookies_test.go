//go:build unit

package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	pkgopenai "github.com/Wei-Shaw/sub2api/internal/pkg/openai"
	coderws "github.com/coder/websocket"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

type headerRecordWSDialer struct {
	mu          sync.Mutex
	seenHeaders []http.Header
	respHeaders http.Header
}

type stubCookieWSConn struct{}

func (*stubCookieWSConn) WriteJSON(context.Context, any) error        { return nil }
func (*stubCookieWSConn) ReadMessage(context.Context) ([]byte, error) { return nil, nil }
func (*stubCookieWSConn) Ping(context.Context) error                  { return nil }
func (*stubCookieWSConn) Close() error                                { return nil }

func (d *headerRecordWSDialer) Dial(_ context.Context, _ string, headers http.Header, _ string) (openAIWSClientConn, int, http.Header, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.seenHeaders = append(d.seenHeaders, cloneHeader(headers))
	return &stubCookieWSConn{}, 0, cloneHeader(d.respHeaders), nil
}

func TestOpenAIWSPool_ChatGPTCookieRegistryExplicitHeaderPrecedence(t *testing.T) {
	dialer := &headerRecordWSDialer{}
	pool := newOpenAIWSConnPool(nil)
	defer pool.Close()
	pool.setClientDialerForTest(dialer)
	pool.chatgptCookies = pkgopenai.NewChatGPTCloudflareCookieRegistry()

	conn, err := pool.dialConn(context.Background(), openAIWSAcquireRequest{
		Account: &Account{ID: 11, Type: AccountTypeOAuth},
		WSURL:   "wss://chatgpt.com/backend-api/codex/responses",
		Headers: http.Header{"Cookie": {"explicit=1"}},
	})
	require.NoError(t, err)
	conn.close()

	require.Len(t, dialer.seenHeaders, 1)
	require.Equal(t, "explicit=1", dialer.seenHeaders[0].Get("Cookie"))
}

func TestOpenAIWSPool_ChatGPTCookiesStayOnAccount(t *testing.T) {
	registry := pkgopenai.NewChatGPTCloudflareCookieRegistry()
	stored := http.Header{}
	stored.Add("Set-Cookie", "__oailb=from-http; Path=/; Secure")
	registry.StoreResponseCookiesString(11, "", "https://chatgpt.com/backend-api/codex/responses", stored)

	dialer := &headerRecordWSDialer{respHeaders: http.Header{}}
	dialer.respHeaders.Add("Set-Cookie", "cf_clearance=clearance; Path=/; Secure")
	dialer.respHeaders.Add("Set-Cookie", "session_token=secret; Path=/; Secure")
	pool := newOpenAIWSConnPool(nil)
	defer pool.Close()
	pool.setClientDialerForTest(dialer)
	pool.chatgptCookies = registry

	dial := func(accountID int64) {
		conn, err := pool.dialConn(context.Background(), openAIWSAcquireRequest{
			Account: &Account{ID: accountID, Type: AccountTypeOAuth},
			WSURL:   "wss://chatgpt.com/backend-api/codex/responses",
		})
		require.NoError(t, err)
		conn.close()
	}
	dial(11)
	dial(12)

	require.Equal(t, "__oailb=from-http", dialer.seenHeaders[0].Get("Cookie"))
	require.Empty(t, dialer.seenHeaders[1].Get("Cookie"))
	require.Contains(t, registry.CookieHeaderString(11, "", "https://chatgpt.com/backend-api/codex/responses"), "cf_clearance=clearance")
	require.NotContains(t, registry.CookieHeaderString(11, "", "https://chatgpt.com/backend-api/codex/responses"), "session_token")
	require.NotContains(t, registry.CookieHeaderString(12, "", "https://chatgpt.com/backend-api/codex/responses"), "__oailb=from-http")
}

func TestOpenAIWSPassthrough_ChatGPTCookiesCrossHandshake(t *testing.T) {
	gin.SetMode(gin.TestMode)
	registry := pkgopenai.NewChatGPTCloudflareCookieRegistry()
	stored := http.Header{}
	stored.Add("Set-Cookie", "__oailb=from-http; Path=/; Secure")
	registry.StoreResponseCookiesString(181, "", "https://chatgpt.com/backend-api/codex/responses", stored)

	cfg := &config.Config{}
	cfg.Security.URLAllowlist.Enabled = false
	cfg.Security.URLAllowlist.AllowInsecureHTTP = true
	cfg.Gateway.OpenAIWS.Enabled = true
	cfg.Gateway.OpenAIWS.OAuthEnabled = true
	cfg.Gateway.OpenAIWS.ResponsesWebsocketsV2 = true
	cfg.Gateway.OpenAIWS.ModeRouterV2Enabled = true
	cfg.Gateway.OpenAIWS.IngressModeDefault = OpenAIWSIngressModeCtxPool
	cfg.Gateway.OpenAIWS.DialTimeoutSeconds = 3
	cfg.Gateway.OpenAIWS.ReadTimeoutSeconds = 3
	cfg.Gateway.OpenAIWS.WriteTimeoutSeconds = 3

	upstreamConn := &openAIWSCaptureConn{events: [][]byte{
		[]byte(`{"type":"response.completed","response":{"id":"resp_cookie","model":"gpt-5.2","usage":{"input_tokens":1,"output_tokens":1}}}`),
	}}
	dialer := &openAIWSCaptureDialer{conn: upstreamConn, handshake: http.Header{}}
	dialer.handshake.Add("Set-Cookie", "cf_clearance=from-ws; Path=/; Secure")
	dialer.handshake.Add("Set-Cookie", "session_token=secret; Path=/; Secure")
	svc := &OpenAIGatewayService{
		cfg:                       cfg,
		httpUpstream:              &httpUpstreamRecorder{},
		cache:                     &stubGatewayCache{},
		openaiWSResolver:          NewOpenAIWSProtocolResolver(cfg),
		toolCorrector:             NewCodexToolCorrector(),
		openaiWSPassthroughDialer: dialer,
		chatgptCookies:            registry,
	}
	account := &Account{
		ID: 181, Name: "oauth-cookie", Platform: PlatformOpenAI, Type: AccountTypeOAuth,
		Status: StatusActive, Schedulable: true, Concurrency: 1,
		Credentials: map[string]any{"access_token": "oauth-token", "chatgpt_account_id": "acct-cookie"},
		Extra:       map[string]any{"openai_oauth_responses_websockets_v2_mode": OpenAIWSIngressModePassthrough},
	}

	serverErrCh := make(chan error, 1)
	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := coderws.Accept(w, r, nil)
		if err != nil {
			serverErrCh <- err
			return
		}
		defer func() { _ = conn.CloseNow() }()
		rec := httptest.NewRecorder()
		ginCtx, _ := gin.CreateTestContext(rec)
		req := r.Clone(r.Context())
		req.Header = req.Header.Clone()
		ginCtx.Request = req
		readCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		_, firstMessage, readErr := conn.Read(readCtx)
		cancel()
		if readErr != nil {
			serverErrCh <- readErr
			return
		}
		serverErrCh <- svc.ProxyResponsesWebSocketFromClient(r.Context(), ginCtx, conn, account, "oauth-token", firstMessage, nil)
	}))
	defer wsServer.Close()

	dialCtx, cancelDial := context.WithTimeout(context.Background(), 3*time.Second)
	clientConn, _, err := coderws.Dial(dialCtx, "ws"+strings.TrimPrefix(wsServer.URL, "http"), nil)
	cancelDial()
	require.NoError(t, err)
	defer func() { _ = clientConn.CloseNow() }()

	writeCtx, cancelWrite := context.WithTimeout(context.Background(), 3*time.Second)
	err = clientConn.Write(writeCtx, coderws.MessageText, []byte(`{"type":"response.create","model":"gpt-5.2","stream":false}`))
	cancelWrite()
	require.NoError(t, err)
	readCtx, cancelRead := context.WithTimeout(context.Background(), 3*time.Second)
	_, event, readErr := clientConn.Read(readCtx)
	cancelRead()
	require.NoError(t, readErr)
	require.Equal(t, "resp_cookie", gjson.GetBytes(event, "response.id").String())
	_ = clientConn.Close(coderws.StatusNormalClosure, "done")
	select {
	case serverErr := <-serverErrCh:
		if serverErr != nil {
			require.Contains(t, serverErr.Error(), "StatusNormalClosure")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("等待 passthrough websocket 结束超时")
	}

	require.Equal(t, "__oailb=from-http", dialer.lastHeaders.Get("Cookie"))
	storedAfter := registry.CookieHeaderString(181, "", "https://chatgpt.com/backend-api/codex/responses")
	require.Contains(t, storedAfter, "cf_clearance=from-ws")
	require.NotContains(t, storedAfter, "session_token")
	require.Empty(t, registry.CookieHeaderString(182, "", "https://chatgpt.com/backend-api/codex/responses"))
}

func TestDialLiveSidebandReplaysAccountScopedChatGPTCookies(t *testing.T) {
	registry := pkgopenai.NewChatGPTCloudflareCookieRegistry()
	stored := http.Header{}
	stored.Add("Set-Cookie", "__oailb=live-route; Path=/; Secure")
	registry.StoreResponseCookiesString(11, "", "https://chatgpt.com/backend-api/codex/responses", stored)

	account := &Account{
		ID: 11, Platform: PlatformOpenAI, Type: AccountTypeOAuth,
		Credentials: map[string]any{"access_token": "test-access-token", "chatgpt_account_id": "acct_test"},
	}
	cipher := newLiveAttestationCipher(&config.Config{JWT: config.JWTConfig{Secret: "live-cookie-test-secret"}})
	sealed, err := cipher.Encrypt(`{"v":1,"s":0,"t":"v1.sideband"}`)
	require.NoError(t, err)
	dialer := &liveTestDialer{
		conn:      newLiveTestFrameConn(),
		handshake: http.Header{"Set-Cookie": {`cf_clearance=live; Path=/; Secure`, `session_token=nope; Path=/; Secure`}},
	}
	svc := &OpenAIGatewayService{
		accountRepo:               &liveTestAccountRepo{account: account},
		openaiWSPassthroughDialer: dialer,
		liveAttestationCipher:     cipher,
		chatgptCookies:            registry,
	}
	conn, err := svc.dialLiveSideband(context.Background(), &LiveCallRecord{
		CallID:                "call_cookie",
		AccountID:             account.ID,
		AttestationCiphertext: sealed,
	})
	require.NoError(t, err)
	require.NotNil(t, conn)
	require.Equal(t, "__oailb=live-route", dialer.headers.Get("Cookie"))
	storedAfter := registry.CookieHeaderString(11, "", "wss://chatgpt.com/backend-api/codex/call_cookie")
	require.Contains(t, storedAfter, "cf_clearance=live")
	require.NotContains(t, storedAfter, "session_token")
	require.Empty(t, registry.CookieHeaderString(12, "", "wss://chatgpt.com/backend-api/codex/call_cookie"))
}
