package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestOpsUpstreamUAChatResponses(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	body := `{"model":"gpt-5.4","messages":[{"role":"user","content":"hello"}]}`
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	c.Request.Header.Set("User-Agent", "deepseek-harness/0.3.0")
	upstream := &httpUpstreamRecorder{resp: &http.Response{StatusCode: 503, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"error":{"message":"overloaded"}}`))}}
	svc := &OpenAIGatewayService{cfg: &config.Config{}, httpUpstream: upstream}
	account := &Account{ID: 42, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"access_token": "test", "chatgpt_account_id": "test"}}
	_, err := svc.ForwardAsChatCompletions(context.Background(), c, account, []byte(body), "", "")
	require.Error(t, err)
	require.Contains(t, upstream.lastReq.URL.Path, "/responses")
	ua := upstream.lastReq.UserAgent()
	require.NotEmpty(t, ua)
	require.NotEqual(t, c.Request.UserAgent(), ua)
	require.Equal(t, ua, OpsLastUpstreamUserAgent(c))
	events, ok := c.MustGet(OpsUpstreamErrorsKey).([]*OpsUpstreamErrorEvent)
	require.True(t, ok)
	require.NotEmpty(t, events)
	require.Equal(t, ua, events[0].UpstreamUserAgent)
}

func TestOpsUpstreamUAHTTPAttempts(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Seen", r.UserAgent())
		w.WriteHeader(503)
	}))
	defer server.Close()
	req, err := http.NewRequest("GET", server.URL, nil)
	require.NoError(t, err)
	for _, ua := range []string{"client-a", "client-b", ""} {
		resp, err := observeOpsHTTP(c, 1, req, func(r *http.Request) (*http.Response, error) {
			r = r.Clone(r.Context())
			if ua != "" {
				r.Header.Set("User-Agent", ua)
			}
			return server.Client().Do(r)
		})
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.NotEmpty(t, resp.Header.Get("Seen"))
		require.Equal(t, resp.Header.Get("Seen"), OpsLastUpstreamUserAgent(c))
		appendOpsUpstreamError(c, OpsUpstreamErrorEvent{AccountID: 1})
	}
	appendOpsUpstreamError(c, OpsUpstreamErrorEvent{AccountID: 2})
	appendOpsUpstreamError(c, OpsUpstreamErrorEvent{AccountID: 1, Stage: string(GatewayFailureStageAccountAuth)})
	_, err = observeOpsHTTP(c, 1, req, func(r *http.Request) (*http.Response, error) { return nil, errors.New("no dispatch") })
	require.Error(t, err)
	require.Empty(t, OpsLastUpstreamUserAgent(c))
	appendOpsUpstreamError(c, OpsUpstreamErrorEvent{AccountID: 1})
	events, ok := c.MustGet(OpsUpstreamErrorsKey).([]*OpsUpstreamErrorEvent)
	require.True(t, ok)
	require.Equal(t, "client-a", events[0].UpstreamUserAgent)
	require.Equal(t, "client-b", events[1].UpstreamUserAgent)
	for _, ev := range events[3:] {
		require.Empty(t, ev.UpstreamUserAgent)
	}
	data, err := json.Marshal(events[0])
	require.NoError(t, err)
	require.Contains(t, string(data), `"upstream_user_agent":"client-a"`)
	data, err = json.Marshal(events[5])
	require.NoError(t, err)
	require.NotContains(t, string(data), `upstream_user_agent`)
	setOpsUpstreamUserAgent(c, 1, "last")
	ClearOpsUpstreamEndpoint(c)
	require.Empty(t, OpsLastUpstreamUserAgent(c))
}

func TestOpsUpstreamUAPooledWS(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	cfg := &config.Config{}
	cfg.Gateway.OpenAIWS.MaxConnsPerAccount = 1
	cfg.Gateway.OpenAIWS.MaxIdlePerAccount = 1
	pool := newOpenAIWSConnPool(cfg)
	defer pool.Close()
	dialer := &openAIWSCountingDialer{}
	pool.setClientDialerForTest(dialer)
	req := openAIWSAcquireRequest{Account: &Account{ID: 99, Platform: PlatformOpenAI, Type: AccountTypeAPIKey}, WSURL: "wss://example.com/v1/responses", Headers: http.Header{"User-Agent": {"initial"}}, HeadersFactory: func(_ context.Context, h http.Header) (http.Header, error) {
		h.Set("User-Agent", "handshake")
		return h, nil
	}}
	lease, err := pool.Acquire(context.Background(), req)
	require.NoError(t, err)
	lease.Release()
	req.Headers.Set("User-Agent", "new-request")
	req.HeadersFactory = nil
	reused, err := pool.Acquire(context.Background(), req)
	require.NoError(t, err)
	defer reused.Release()
	require.True(t, reused.Reused())
	require.Equal(t, 1, dialer.DialCount())
	BeginOpsStreamTurn(c, 1)
	recordOpsWSUserAgent(c, 99, reused, nil)
	require.Equal(t, "handshake", OpsLastUpstreamUserAgent(c))
	appendOpsUpstreamError(c, OpsUpstreamErrorEvent{AccountID: 99})
	MarkOpsStreamError(c, "api_error", "failed", 503)
	BeginOpsStreamTurn(c, 2)
	require.Empty(t, OpsLastUpstreamUserAgent(c))
	recordOpsWSUserAgent(c, 99, nil, &openAIWSDialError{handshakeUserAgent: "rejected", StatusCode: 403})
	require.Equal(t, "rejected", OpsLastUpstreamUserAgent(c))
	first := GetOpsStreamErrors(c)[0]
	require.Equal(t, "handshake", first.UpstreamUserAgent)
	require.Equal(t, "handshake", first.UpstreamErrors[0].UpstreamUserAgent)
	recordOpsWSUserAgent(c, 99, nil, context.DeadlineExceeded)
	require.Empty(t, OpsLastUpstreamUserAgent(c))
}
