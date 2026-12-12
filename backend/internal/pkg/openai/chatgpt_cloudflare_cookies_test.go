//go:build unit

package openai

import (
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
