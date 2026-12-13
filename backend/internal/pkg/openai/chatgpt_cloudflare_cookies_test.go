//go:build unit

package openai

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIsAllowedChatGPTHost(t *testing.T) {
	allowed := []string{
		"chatgpt.com",
		"CHATGPT.COM",
		"chatgpt.com.",
		"foo.chatgpt.com",
		"staging.chatgpt.com",
		"chat.openai.com",
		"chatgpt-staging.com",
		"api.chatgpt-staging.com",
	}
	for _, host := range allowed {
		require.True(t, IsAllowedChatGPTHost(host), "expected host %q to be allowed", host)
	}

	disallowed := []string{
		"",
		".chatgpt.com",
		".chatgpt-staging.com",
		"notchatgpt.com",
		"chatgpt.com.example",
		"api.openai.com",
		"foo.chat.openai.com",
		"127.0.0.1",
	}
	for _, host := range disallowed {
		require.False(t, IsAllowedChatGPTHost(host), "expected host %q to be rejected", host)
	}
}

func TestIsAllowedChatGPTCloudflareCookieName(t *testing.T) {
	allowed := []string{
		"__cf_bm",
		"__cflb",
		"__cfruid",
		"__cfseq",
		"__cfwaitingroom",
		"__oailb",
		"_cfuvid",
		"cf_clearance",
		"cf_ob_info",
		"cf_use_ob",
		"cf_chl_rc_i",
		"cf_chl_2",
	}
	for _, name := range allowed {
		require.True(t, IsAllowedChatGPTCloudflareCookieName(name), "expected cookie %q to be allowed", name)
	}

	disallowed := []string{
		"",
		"account_cookie",
		"user_pref",
		"not_cf_clearance",
		"cf_chl",
		"custom_id",
	}
	for _, name := range disallowed {
		require.False(t, IsAllowedChatGPTCloudflareCookieName(name), "expected cookie %q to be rejected", name)
	}
}

func TestChatGPTCloudflareCookieRegistry_ScopesAllowlistedCookies(t *testing.T) {
	registry := NewChatGPTCloudflareCookieRegistry()
	httpsURL := "https://chatgpt.com/backend-api/codex/responses"
	wssURL := "wss://chatgpt.com/backend-api/codex/responses"
	headers := http.Header{}
	headers.Add("Set-Cookie", "__oailb=route-a; Path=/; Secure")
	headers.Add("Set-Cookie", "session_token=secret; Path=/; Secure")
	headers.Add("Set-Cookie", "__oailb=evil; Domain=evil.example; Path=/; Secure")
	registry.StoreResponseCookiesString(11, "http://proxy-a.example:8080", httpsURL, headers)

	got := registry.CookieHeaderString(11, "http://proxy-a.example:8080/", wssURL)
	require.Equal(t, "__oailb=route-a", got)
	require.NotContains(t, got, "session_token")
	require.NotContains(t, got, "Path=")
	require.Empty(t, registry.CookieHeaderString(12, "http://proxy-a.example:8080", wssURL))
	require.Empty(t, registry.CookieHeaderString(11, "http://proxy-b.example:8080", wssURL))
	require.Empty(t, registry.CookieHeaderString(11, "http://proxy-a.example:8080", "https://api.openai.com/v1/responses"))
	require.Empty(t, registry.CookieHeaderString(0, "http://proxy-a.example:8080", wssURL))

	expired := http.Header{}
	expired.Add("Set-Cookie", "__oailb=; Path=/; Secure; Max-Age=0")
	registry.StoreResponseCookiesString(11, "http://proxy-a.example:8080", httpsURL, expired)
	require.Empty(t, registry.CookieHeaderString(11, "http://proxy-a.example:8080", wssURL))
}
