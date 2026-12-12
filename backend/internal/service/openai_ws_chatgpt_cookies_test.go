//go:build unit

package service

import (
	"context"
	"net/http"
	"sync"
	"testing"

	pkgopenai "github.com/Wei-Shaw/sub2api/internal/pkg/openai"
	"github.com/stretchr/testify/require"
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
