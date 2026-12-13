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

func TestChatGPTCloudflareCookieTransport_ReplaysOnlyAllowlistedCookiesForSameAccount(t *testing.T) {
	registry := pkgopenai.NewChatGPTCloudflareCookieRegistry()
	svc := &httpUpstreamService{chatgptCookies: registry}
	seen := make([]string, 0, 2)
	baseClient := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		seen = append(seen, req.Header.Get("Cookie"))
		header := make(http.Header)
		header.Add("Set-Cookie", "__oailb=from-http; Path=/; Secure")
		header.Add("Set-Cookie", "oai-did=secret; Path=/; Secure")
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     header,
			Body:       io.NopCloser(strings.NewReader("ok")),
		}, nil
	})}

	do := func(accountID int64, cookie string) {
		req, err := http.NewRequest(http.MethodPost, "https://chatgpt.com/backend-api/codex/responses", nil)
		require.NoError(t, err)
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		client := svc.httpClientWithChatGPTCloudflareCookies(baseClient, req, accountID, "")
		resp, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
	}

	do(101, "")
	do(101, "")
	do(202, "")
	do(101, "explicit=1")

	require.Equal(t, []string{"", "__oailb=from-http", "", "explicit=1"}, seen)
	require.NotContains(t, strings.Join(seen, "\n"), "oai-did")
}
