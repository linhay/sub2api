package service

import (
	"net/http"
	"strings"

	pkgopenai "github.com/Wei-Shaw/sub2api/internal/pkg/openai"
)

func (s *OpenAIGatewayService) chatGPTCookieRegistry() *pkgopenai.ChatGPTCloudflareCookieRegistry {
	if s != nil && s.chatgptCookies != nil {
		return s.chatgptCookies
	}
	if s != nil && s.openaiWSPool != nil && s.openaiWSPool.chatgptCookies != nil {
		return s.openaiWSPool.chatgptCookies
	}
	return pkgopenai.DefaultChatGPTCloudflareCookieRegistry()
}

// applyChatGPTCloudflareRequestCookies copies headers before adding an
// allowlisted Cookie value. An explicit Cookie header is left unchanged.
func applyChatGPTCloudflareRequestCookies(registry *pkgopenai.ChatGPTCloudflareCookieRegistry, accountID int64, proxyURL, rawURL string, headers http.Header) http.Header {
	if registry == nil || accountID <= 0 {
		return headers
	}
	if headers != nil && strings.TrimSpace(headers.Get("Cookie")) != "" {
		return headers
	}
	cookieHeader := registry.CookieHeaderString(accountID, proxyURL, rawURL)
	if cookieHeader == "" {
		return headers
	}
	if headers == nil {
		headers = make(http.Header)
	} else {
		headers = headers.Clone()
	}
	headers.Set("Cookie", cookieHeader)
	return headers
}

func storeChatGPTCloudflareResponseCookies(registry *pkgopenai.ChatGPTCloudflareCookieRegistry, accountID int64, proxyURL, rawURL string, respHeaders http.Header) {
	if registry == nil || accountID <= 0 || len(respHeaders) == 0 {
		return
	}
	registry.StoreResponseCookiesString(accountID, proxyURL, rawURL, respHeaders)
}
