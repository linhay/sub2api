package service

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

// S2A-CODEX-008: OpenAI API Key accounts (platform API / custom base URL) must
// present the same outbound fingerprint as DeepSeek Harness (DSH) talking to
// api.openai.com directly. Codex-only identity headers (notably `originator`)
// trigger 400 codex_byok_restricted_by_api_credit_promo on organizations
// enrolled in the monthly API Credits benefit, so API-key egress keeps the
// DSH / pi-ai / OpenAI-SDK header set and never the Codex one.
//
// Baseline captured from @earendil-works/pi-ai@0.85.1 + OpenAI Node SDK
// 6.40.0 + Node v22.23.2 (macOS arm64) with DSH's attribution User-Agent
// override; see SP-1114 section 5.4.1.
const (
	openAIDSHDefaultUserAgent        = "deepseek-harness/0.3.0-rc.5 (+https://github.com/deepseek-ai/deepseek-harness) dsh-profile/desktop"
	openAIDSHDefaultAccept           = "application/json"
	openAIDSHDefaultAcceptLanguage   = "*"
	openAIDSHDefaultSecFetchMode     = "cors"
	openAIDSHStainlessLang           = "js"
	openAIDSHStainlessPackageVersion = "6.40.0"
	openAIDSHStainlessRuntime        = "node"
	openAIDSHStainlessRuntimeVersion = "v22.23.2"
	openAIDSHStainlessRetryCount     = "0"
)

// openaiApiKeyDSHAllowedHeaders is the inbound header whitelist for OpenAI API
// Key accounts while the DSH fingerprint is enabled. It drops every Codex-only
// header and admits the DSH / pi-ai / OpenAI-SDK header set, which
// applyOpenAIApiKeyDSHFingerprint then completes with template defaults.
//
// accept-encoding is deliberately absent: copying the inbound
// "gzip, deflate" disables Go net/http's transparent gzip decompression and
// would hand compressed bodies to existing response handlers. The DSH baseline
// value needs explicit decompression and is tracked as phase 2 (SP-1114 5.4.3).
var openaiApiKeyDSHAllowedHeaders = map[string]bool{
	"accept":                      true,
	"accept-language":             true,
	"content-type":                true,
	"user-agent":                  true,
	"session_id":                  true,
	"sec-fetch-mode":              true,
	"x-client-request-id":         true,
	"x-stainless-lang":            true,
	"x-stainless-package-version": true,
	"x-stainless-os":              true,
	"x-stainless-arch":            true,
	"x-stainless-runtime":         true,
	"x-stainless-runtime-version": true,
	"x-stainless-retry-count":     true,
	// Responses Lite is a functional opt-in for API-key requests, not a Codex identity header.
	responsesLiteHeaderKey: true,
}

const opsClientUserAgentKey = "ops_gateway_client_ua"

// SetOpsClientUserAgent records the original client User-Agent verified from
// the Router's X-Tod-Ua-Trace header (see handler.consumeGatewayUA). The Router
// rewrites User-Agent to a Codex identity before forwarding, so API-key
// egress needs this verified value to restore the real client identity.
func SetOpsClientUserAgent(c *gin.Context, ua string) {
	if c == nil {
		return
	}
	value := strings.TrimSpace(strings.ToValidUTF8(ua, ""))
	if value == "" || strings.ContainsAny(value, "\r\n\x00") {
		return
	}
	c.Set(opsClientUserAgentKey, truncateUTF8(value, 512))
}

// OpsClientUserAgent returns the verified original client User-Agent captured
// from X-Tod-Ua-Trace, or "" when the request carried no valid trace.
func OpsClientUserAgent(c *gin.Context) string {
	if c == nil {
		return ""
	}
	value, ok := c.Get(opsClientUserAgentKey)
	if !ok {
		return ""
	}
	ua, _ := value.(string)
	return strings.TrimSpace(ua)
}

func isOpenAIApiKeyAccount(account *Account) bool {
	return account != nil && account.IsOpenAI() && account.Type == AccountTypeAPIKey
}

// isOpenAIOfficialAPIKeyAccount reports whether an OpenAI API Key account
// targets the official OpenAI Platform API (api.openai.com) rather than a
// third-party OpenAI-compatible base URL. Only the official platform enforces
// the organization-level Codex restriction this fingerprint exists to avoid.
func isOpenAIOfficialAPIKeyAccount(account *Account) bool {
	if !isOpenAIApiKeyAccount(account) {
		return false
	}
	if account.UsesNativeCNResponses() {
		return false
	}
	raw := strings.TrimSpace(account.GetOpenAIBaseURL())
	if raw == "" {
		return !account.IsMultiProtocolAPIKey()
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(parsed.Hostname()), "api.openai.com")
}

func (s *OpenAIGatewayService) openAIApiKeyDSHFingerprintEnabled(account *Account) bool {
	if !isOpenAIOfficialAPIKeyAccount(account) {
		return false
	}
	return s == nil || s.cfg == nil || !s.cfg.Gateway.DisableOpenAIApiKeyDSHFingerprint
}

// openAIForwardClientHeaderAllowed reports whether an inbound header may be
// copied to a non-passthrough OpenAI upstream request.
func (s *OpenAIGatewayService) openAIForwardClientHeaderAllowed(account *Account, lowerKey string, allowCodexOAuthSession bool) bool {
	if s.openAIApiKeyDSHFingerprintEnabled(account) {
		return openaiApiKeyDSHAllowedHeaders[lowerKey]
	}
	if isOpenAIApiKeyAccount(account) {
		return openaiAllowedHeaders[lowerKey]
	}
	return openaiAllowedHeaders[lowerKey] || (allowCodexOAuthSession && openaiCodexOAuthSessionAllowedHeaders[lowerKey])
}

// openAIPassthroughClientHeaderAllowed reports whether an inbound header may
// be copied to a passthrough OpenAI upstream request.
func (s *OpenAIGatewayService) openAIPassthroughClientHeaderAllowed(account *Account, lowerKey string, allowTimeoutHeaders bool) bool {
	if s.openAIApiKeyDSHFingerprintEnabled(account) {
		if isOpenAIPassthroughTimeoutHeader(lowerKey) {
			return allowTimeoutHeaders
		}
		return openaiApiKeyDSHAllowedHeaders[lowerKey]
	}
	return isOpenAIPassthroughAllowedRequestHeader(lowerKey, allowTimeoutHeaders)
}

// applyOpenAIApiKeyDSHFingerprint normalizes an OpenAI API Key account's
// outbound headers to the DSH direct-to-api.openai.com fingerprint. It must run
// after inbound whitelist copying and before account-level header overrides.
// OAuth / SetupToken / PAT accounts (Codex protocol) are untouched.
func (s *OpenAIGatewayService) applyOpenAIApiKeyDSHFingerprint(c *gin.Context, account *Account, h http.Header) {
	if h == nil || !s.openAIApiKeyDSHFingerprintEnabled(account) {
		return
	}

	// 1. Strip Codex-only identity/telemetry headers. `originator` is the
	// necessary and sufficient trigger for codex_byok_restricted_by_api_credit_promo
	// (SP-1114 5.2); `openai-beta`, `conversation_id` and every `x-codex-*`
	// header are absent from the DSH baseline as well.
	deleteOpenAIHeaderEqualFold(h, "originator")
	deleteOpenAIHeaderEqualFold(h, "version")
	deleteOpenAIHeaderEqualFold(h, "openai-beta")
	deleteOpenAIHeaderEqualFold(h, "conversation_id")
	for key := range h {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(key)), "x-codex-") {
			delete(h, key)
		}
	}

	// 2. User-Agent: restore the verified inbound client UA when the Router
	// supplied a signed trace, otherwise project the DSH template.
	ua := OpsClientUserAgent(c)
	if ua == "" {
		ua = openAIDSHDefaultUserAgent
	}
	h.Set("user-agent", ua)

	// 3. DSH / OpenAI SDK header set, preserving client-supplied values.
	setOpenAIHeaderIfEmpty(h, "accept", openAIDSHDefaultAccept)
	setOpenAIHeaderIfEmpty(h, "accept-language", openAIDSHDefaultAcceptLanguage)
	setOpenAIHeaderIfEmpty(h, "sec-fetch-mode", openAIDSHDefaultSecFetchMode)
	if strings.TrimSpace(h.Get("x-client-request-id")) == "" {
		if sessionID := strings.TrimSpace(h.Get("session_id")); sessionID != "" {
			h.Set("x-client-request-id", sessionID)
		}
	}

	// The DSH UA string itself carries no OS token, so bucket the stainless
	// platform from the inbound client UA (Router-rewritten Codex UA carries the
	// client OS) and fall back to the account OS bucket when absent.
	osBucket := s.codexRequestOSBucket(c, account)
	if c != nil && c.Request != nil {
		if inboundUA := strings.TrimSpace(c.Request.Header.Get("User-Agent")); inboundUA != "" {
			osBucket = classifyCodexUAOSBucket(inboundUA)
		}
	}
	stainlessOS, stainlessArch := openAIDSHStainlessPlatform(osBucket)
	setOpenAIHeaderIfEmpty(h, "x-stainless-lang", openAIDSHStainlessLang)
	setOpenAIHeaderIfEmpty(h, "x-stainless-package-version", openAIDSHStainlessPackageVersion)
	setOpenAIHeaderIfEmpty(h, "x-stainless-os", stainlessOS)
	setOpenAIHeaderIfEmpty(h, "x-stainless-arch", stainlessArch)
	setOpenAIHeaderIfEmpty(h, "x-stainless-runtime", openAIDSHStainlessRuntime)
	setOpenAIHeaderIfEmpty(h, "x-stainless-runtime-version", openAIDSHStainlessRuntimeVersion)
	setOpenAIHeaderIfEmpty(h, "x-stainless-retry-count", openAIDSHStainlessRetryCount)
}

func setOpenAIHeaderIfEmpty(h http.Header, name, value string) {
	if strings.TrimSpace(h.Get(name)) == "" {
		h.Set(name, value)
	}
}

// openAIDSHStainlessPlatform maps a Codex OS bucket to the x-stainless-os /
// x-stainless-arch pair probed from the DSH baseline (macOS arm64).
func openAIDSHStainlessPlatform(osBucket string) (string, string) {
	switch normalizeCodexOSBucket(osBucket) {
	case codexOSBucketWindows:
		return "Windows", "x64"
	case codexOSBucketLinux:
		return "Linux", "x64"
	default:
		return "MacOS", "arm64"
	}
}
