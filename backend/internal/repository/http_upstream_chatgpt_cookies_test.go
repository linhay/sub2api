//go:build unit

package repository

import (
	"io"
	"net/http"
	"strings"
	"testing"

	pkgopenai "github.com/Wei-Shaw/sub2api/internal/pkg/openai"
	"github.com/stretchr/testify/require"
)

func TestChatGPTCloudflareCookieTransport_SkipsNonChatGPTAndPlainHTTP(t *testing.T) {
	registry := pkgopenai.NewChatGPTCloudflareCookieRegistry()
	svc := &httpUpstreamService{chatgptCookies: registry}
	baseClient := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})}

	for _, rawURL := range []string{
		"https://api.openai.com/v1/responses",
		"http://chatgpt.com/backend-api/codex/responses",
	} {
		req, err := http.NewRequest(http.MethodPost, rawURL, nil)
		require.NoError(t, err)
		got := svc.httpClientWithChatGPTCloudflareCookies(baseClient, req, 101, "")
		require.Same(t, baseClient, got, "expected passthrough client for %s", rawURL)
	}
}
