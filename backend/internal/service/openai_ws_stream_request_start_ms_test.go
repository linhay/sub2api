package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	coderws "github.com/coder/websocket"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

type openAIWSWriteFailOnceConn struct {
	mu      sync.Mutex
	writes  []map[string]any
	failErr error
}

func (c *openAIWSWriteFailOnceConn) WriteJSON(_ context.Context, value any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch payload := value.(type) {
	case map[string]any:
		c.writes = append(c.writes, cloneMapStringAny(payload))
	case json.RawMessage:
		var parsed map[string]any
		if err := decodeOpenAIJSONUseNumber(payload, &parsed); err == nil {
			c.writes = append(c.writes, cloneMapStringAny(parsed))
		}
	case []byte:
		var parsed map[string]any
		if err := decodeOpenAIJSONUseNumber(payload, &parsed); err == nil {
			c.writes = append(c.writes, cloneMapStringAny(parsed))
		}
	}
	return c.failErr
}

func (c *openAIWSWriteFailOnceConn) ReadMessage(_ context.Context) ([]byte, error) {
	return nil, errOpenAIWSConnClosed
}

func (c *openAIWSWriteFailOnceConn) Ping(_ context.Context) error { return nil }
func (c *openAIWSWriteFailOnceConn) Close() error                 { return nil }

type openAIWSSequenceDialer struct {
	mu        sync.Mutex
	conns     []openAIWSClientConn
	dialCount int
}

func (d *openAIWSSequenceDialer) Dial(
	_ context.Context,
	_ string,
	_ http.Header,
	_ string,
) (openAIWSClientConn, int, http.Header, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	idx := d.dialCount
	d.dialCount++
	if idx >= len(d.conns) {
		return nil, 0, nil, errors.New("unexpected extra dial")
	}
	return d.conns[idx], 0, nil, nil
}

func TestStampOpenAIWSStreamRequestStartMsHelpers(t *testing.T) {
	origNow := openAIWSStreamRequestStartMsNow
	defer func() { openAIWSStreamRequestStartMsNow = origNow }()

	var tick atomic.Int64
	tick.Store(1700000001000)
	openAIWSStreamRequestStartMsNow = func() time.Time {
		return time.UnixMilli(tick.Load())
	}

	oauthAccount := &Account{
		ID:       101,
		Platform: PlatformOpenAI,
		Type:     AccountTypeOAuth,
		Status:   StatusActive,
	}
	apiKeyAccount := &Account{
		ID:       102,
		Platform: PlatformOpenAI,
		Type:     AccountTypeAPIKey,
		Status:   StatusActive,
	}

	t.Run("map helper clones without aliasing and refreshes timestamp", func(t *testing.T) {
		origMeta := map[string]any{
			"session_id":                            "sess-1",
			openAIWSStreamRequestStartMsMetadataKey: "stale-ms",
		}
		origPayload := map[string]any{
			"type":            "response.create",
			"model":           "gpt-5.2",
			"client_metadata": origMeta,
		}

		first := stampOpenAIWSStreamRequestStartMsMap(origPayload, oauthAccount)
		tick.Store(1700000002500)
		second := stampOpenAIWSStreamRequestStartMsMap(origPayload, oauthAccount)

		require.Equal(t, "stale-ms", origMeta[openAIWSStreamRequestStartMsMetadataKey], "original client_metadata must not be mutated")
		firstMeta, ok := first["client_metadata"].(map[string]any)
		require.True(t, ok)
		secondMeta, ok := second["client_metadata"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "1700000001000", firstMeta[openAIWSStreamRequestStartMsMetadataKey])
		require.Equal(t, "1700000002500", secondMeta[openAIWSStreamRequestStartMsMetadataKey])
		require.Equal(t, "sess-1", firstMeta["session_id"])
		require.Equal(t, "sess-1", secondMeta["session_id"])
	})

	t.Run("raw helper refreshes timestamp and skips non-response.create and api key", func(t *testing.T) {
		rawCreate := []byte(`{"type":"response.create","model":"gpt-5.2","client_metadata":{"thread_id":"t-1","x-codex-ws-stream-request-start-ms":"100"}}`)
		tick.Store(1700000003000)
		first := stampOpenAIWSStreamRequestStartMsRaw(rawCreate, oauthAccount)
		tick.Store(1700000004200)
		second := stampOpenAIWSStreamRequestStartMsRaw(rawCreate, oauthAccount)

		require.Equal(t, "100", gjson.GetBytes(rawCreate, "client_metadata.x-codex-ws-stream-request-start-ms").String())
		require.Equal(t, "1700000003000", gjson.GetBytes(first, "client_metadata.x-codex-ws-stream-request-start-ms").String())
		require.Equal(t, "1700000004200", gjson.GetBytes(second, "client_metadata.x-codex-ws-stream-request-start-ms").String())
		require.Equal(t, "t-1", gjson.GetBytes(second, "client_metadata.thread_id").String())

		// API key accounts must not be stamped.
		apiKeyOut := stampOpenAIWSStreamRequestStartMsRaw(rawCreate, apiKeyAccount)
		require.Equal(t, string(rawCreate), string(apiKeyOut))

		// Non-response.create frames must not be stamped.
		cancelFrame := []byte(`{"type":"response.cancel","response_id":"resp_1"}`)
		cancelOut := stampOpenAIWSStreamRequestStartMsRaw(cancelFrame, oauthAccount)
		require.Equal(t, string(cancelFrame), string(cancelOut))
	})

	t.Run("raw helper does not mutate an equal-length timestamp in place", func(t *testing.T) {
		rawCreate := []byte(`{"type":"response.create","client_metadata":{"x-codex-ws-stream-request-start-ms":"1700000003000"}}`)
		original := append([]byte(nil), rawCreate...)
		tick.Store(1700000004200)
		out := stampOpenAIWSStreamRequestStartMsRaw(rawCreate, oauthAccount)
		require.Equal(t, string(original), string(rawCreate), "session payload must stay unchanged when the new timestamp has the same width")
		require.Equal(t, "1700000004200", gjson.GetBytes(out, "client_metadata.x-codex-ws-stream-request-start-ms").String())
	})
}

func TestOpenAIWSStreamRequestStartMsRefreshedOnRetry(t *testing.T) {
	gin.SetMode(gin.TestMode)

	origNow := openAIWSStreamRequestStartMsNow
	defer func() { openAIWSStreamRequestStartMsNow = origNow }()

	timestamps := []int64{1700000010000, 1700000011750}
	var callIdx atomic.Int64
	openAIWSStreamRequestStartMsNow = func() time.Time {
		idx := int(callIdx.Add(1) - 1)
		if idx >= len(timestamps) {
			idx = len(timestamps) - 1
		}
		return time.UnixMilli(timestamps[idx])
	}

	cfg := &config.Config{}
	cfg.Gateway.OpenAIWS.Enabled = true
	cfg.Gateway.OpenAIWS.OAuthEnabled = true
	cfg.Gateway.OpenAIWS.ResponsesWebsocketsV2 = true
	cfg.Gateway.OpenAIWS.MaxConnsPerAccount = 2
	cfg.Gateway.OpenAIWS.MinIdlePerAccount = 0
	cfg.Gateway.OpenAIWS.MaxIdlePerAccount = 2

	failConn := &openAIWSWriteFailOnceConn{
		failErr: errors.New("simulated transient ws write failure"),
	}
	okConn := &openAIWSCaptureConn{
		events: [][]byte{
			[]byte(`{"type":"response.completed","response":{"id":"resp_retry_ok","model":"gpt-5.2","usage":{"input_tokens":1,"output_tokens":1}}}`),
		},
	}
	dialer := &openAIWSSequenceDialer{
		conns: []openAIWSClientConn{failConn, okConn},
	}
	pool := newOpenAIWSConnPool(cfg)
	pool.setClientDialerForTest(dialer)

	svc := &OpenAIGatewayService{
		cfg:              cfg,
		httpUpstream:     &httpUpstreamRecorder{},
		cache:            &stubGatewayCache{},
		openaiWSResolver: NewOpenAIWSProtocolResolver(cfg),
		toolCorrector:    NewCodexToolCorrector(),
		openaiWSPool:     pool,
	}

	account := &Account{
		ID:          170,
		Name:        "openai-oauth-ws-retry-ts",
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Concurrency: 2,
		Credentials: map[string]any{
			"access_token":       "oauth-token",
			"chatgpt_account_id": "acct-ws-retry-ts",
		},
		Extra: map[string]any{
			"responses_websockets_v2_enabled": true,
		},
	}

	body := []byte(`{"model":"gpt-5.2","stream":false,"input":[{"type":"input_text","text":"retry me"}]}`)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/openai/v1/responses", nil)
	c.Request.Header.Set("session-id", "0195f000-0000-7000-8000-000000000001")

	result, err := svc.Forward(context.Background(), c, account, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Equal(t, "resp_retry_ok", result.RequestID)

	require.Len(t, failConn.writes, 1, "first attempt should have written once before failing")
	require.Len(t, okConn.writes, 1, "retry attempt should have written once and succeeded")

	firstTS := gjson.Get(requestToJSONString(failConn.writes[0]), "client_metadata.x-codex-ws-stream-request-start-ms").String()
	secondTS := gjson.Get(requestToJSONString(okConn.writes[0]), "client_metadata.x-codex-ws-stream-request-start-ms").String()
	require.Equal(t, "1700000010000", firstTS)
	require.Equal(t, "1700000011750", secondTS)
	require.NotEqual(t, firstTS, secondTS, "retry must refresh x-codex-ws-stream-request-start-ms")
}

func TestOpenAIWSStreamRequestStartMsPrewarmAndMainDistinct(t *testing.T) {
	gin.SetMode(gin.TestMode)

	origNow := openAIWSStreamRequestStartMsNow
	defer func() { openAIWSStreamRequestStartMsNow = origNow }()

	timestamps := []int64{1700000020000, 1700000020500}
	var callIdx atomic.Int64
	openAIWSStreamRequestStartMsNow = func() time.Time {
		idx := int(callIdx.Add(1) - 1)
		if idx >= len(timestamps) {
			idx = len(timestamps) - 1
		}
		return time.UnixMilli(timestamps[idx])
	}

	cfg := &config.Config{}
	cfg.Gateway.OpenAIWS.Enabled = true
	cfg.Gateway.OpenAIWS.OAuthEnabled = true
	cfg.Gateway.OpenAIWS.ResponsesWebsocketsV2 = true
	cfg.Gateway.OpenAIWS.PrewarmGenerateEnabled = true
	cfg.Gateway.OpenAIWS.MaxConnsPerAccount = 1
	cfg.Gateway.OpenAIWS.MinIdlePerAccount = 0
	cfg.Gateway.OpenAIWS.MaxIdlePerAccount = 1

	captureConn := &openAIWSCaptureConn{
		events: [][]byte{
			[]byte(`{"type":"response.completed","response":{"id":"resp_prewarm","model":"gpt-5.2","usage":{"input_tokens":0,"output_tokens":0}}}`),
			[]byte(`{"type":"response.completed","response":{"id":"resp_main","model":"gpt-5.2","usage":{"input_tokens":1,"output_tokens":1}}}`),
		},
	}
	pool := newOpenAIWSConnPool(cfg)
	pool.setClientDialerForTest(&openAIWSCaptureDialer{conn: captureConn})

	svc := &OpenAIGatewayService{
		cfg:              cfg,
		httpUpstream:     &httpUpstreamRecorder{},
		cache:            &stubGatewayCache{},
		openaiWSResolver: NewOpenAIWSProtocolResolver(cfg),
		toolCorrector:    NewCodexToolCorrector(),
		openaiWSPool:     pool,
	}

	account := &Account{
		ID:          171,
		Name:        "openai-oauth-ws-prewarm-ts",
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Concurrency: 1,
		Credentials: map[string]any{
			"access_token":       "oauth-token",
			"chatgpt_account_id": "acct-ws-prewarm-ts",
		},
		Extra: map[string]any{
			"responses_websockets_v2_enabled": true,
		},
	}

	body := []byte(`{"model":"gpt-5.2","stream":false,"input":[{"type":"input_text","text":"hello"}]}`)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/openai/v1/responses", nil)
	c.Request.Header.Set("session-id", "0195f000-0000-7000-8000-000000000002")

	result, err := svc.Forward(context.Background(), c, account, body)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Equal(t, "resp_main", result.RequestID)

	require.Len(t, captureConn.writes, 2)
	prewarmJSON := requestToJSONString(captureConn.writes[0])
	mainJSON := requestToJSONString(captureConn.writes[1])

	require.False(t, gjson.Get(prewarmJSON, "generate").Bool())
	require.Equal(t, "1700000020000", gjson.Get(prewarmJSON, "client_metadata.x-codex-ws-stream-request-start-ms").String())
	require.Equal(t, "1700000020500", gjson.Get(mainJSON, "client_metadata.x-codex-ws-stream-request-start-ms").String())
}

func TestOpenAIWSStreamRequestStartMsPassthroughFirstFrame(t *testing.T) {
	gin.SetMode(gin.TestMode)

	origNow := openAIWSStreamRequestStartMsNow
	defer func() { openAIWSStreamRequestStartMsNow = origNow }()
	openAIWSStreamRequestStartMsNow = func() time.Time {
		return time.UnixMilli(1700000030000)
	}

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

	upstreamConn := &openAIWSCaptureConn{
		events: [][]byte{
			[]byte(`{"type":"response.completed","response":{"id":"resp_passthrough_stamp","model":"gpt-5.2","usage":{"input_tokens":1,"output_tokens":1}}}`),
		},
	}
	svc := &OpenAIGatewayService{
		cfg:                       cfg,
		httpUpstream:              &httpUpstreamRecorder{},
		cache:                     &stubGatewayCache{},
		openaiWSResolver:          NewOpenAIWSProtocolResolver(cfg),
		toolCorrector:             NewCodexToolCorrector(),
		openaiWSPassthroughDialer: &openAIWSCaptureDialer{conn: upstreamConn},
	}
	account := &Account{
		ID:          172,
		Name:        "openai-oauth-ws-passthrough-ts",
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Concurrency: 1,
		Credentials: map[string]any{
			"access_token":       "oauth-token",
			"chatgpt_account_id": "acct-ws-passthrough-ts",
		},
		Extra: map[string]any{
			"openai_oauth_responses_websockets_v2_mode": OpenAIWSIngressModePassthrough,
		},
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

	clientPayload := []byte(`{"type":"response.create","model":"gpt-5.2","stream":false,"client_metadata":{"thread_id":"client-thread"}}`)
	writeCtx, cancelWrite := context.WithTimeout(context.Background(), 3*time.Second)
	err = clientConn.Write(writeCtx, coderws.MessageText, clientPayload)
	cancelWrite()
	require.NoError(t, err)

	readCtx, cancelRead := context.WithTimeout(context.Background(), 3*time.Second)
	_, event, readErr := clientConn.Read(readCtx)
	cancelRead()
	require.NoError(t, readErr)
	require.Equal(t, "resp_passthrough_stamp", gjson.GetBytes(event, "response.id").String())
	_ = clientConn.Close(coderws.StatusNormalClosure, "done")

	select {
	case serverErr := <-serverErrCh:
		if serverErr != nil {
			require.Contains(t, serverErr.Error(), "StatusNormalClosure")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("等待 passthrough websocket 结束超时")
	}

	require.Len(t, upstreamConn.writes, 1)
	written := requestToJSONString(upstreamConn.writes[0])
	require.Equal(t, "1700000030000", gjson.Get(written, "client_metadata.x-codex-ws-stream-request-start-ms").String())
	require.NotEmpty(t, gjson.Get(written, "client_metadata.thread_id").String())
	require.Equal(t, "", gjson.GetBytes(clientPayload, "client_metadata.x-codex-ws-stream-request-start-ms").String())
}
