package openai

import (
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/proxyurl"
	"golang.org/x/net/publicsuffix"
)

const (
	chatGPTCookieDirectProxyKey    = "direct"
	defaultChatGPTCookieMaxEntries = 4096
	defaultChatGPTCookieIdleTTL    = 2 * time.Hour
)

var (
	defaultChatGPTCloudflareCookieRegistryOnce sync.Once
	defaultChatGPTCloudflareCookieRegistry     *ChatGPTCloudflareCookieRegistry
)

// IsAllowedChatGPTHost returns whether host is a first-party ChatGPT host
// eligible for Cloudflare and __oailb infrastructure cookie handling, aligned
// with Codex CLI's chatgpt_hosts::is_allowed_chatgpt_host.
func IsAllowedChatGPTHost(host string) bool {
	normalized := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if normalized == "" {
		return false
	}
	switch normalized {
	case "chatgpt.com", "chat.openai.com", "chatgpt-staging.com":
		return true
	}
	for _, suffix := range []string{".chatgpt.com", ".chatgpt-staging.com"} {
		if len(normalized) > len(suffix) && strings.HasSuffix(normalized, suffix) {
			return true
		}
	}
	return false
}

// IsAllowedChatGPTCloudflareCookieName returns whether name is an allowlisted
// Cloudflare infrastructure cookie or OpenAI's __oailb routing cookie.
// Account, auth, and session cookies are strictly rejected.
func IsAllowedChatGPTCloudflareCookieName(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	switch name {
	case "__cf_bm",
		"__cflb",
		"__cfruid",
		"__cfseq",
		"__cfwaitingroom",
		"__oailb",
		"_cfuvid",
		"cf_clearance",
		"cf_ob_info",
		"cf_use_ob":
		return true
	}
	return strings.HasPrefix(name, "cf_chl_")
}

// NormalizeChatGPTCookieURL normalizes an HTTPS or WSS ChatGPT URL into the
// canonical HTTPS cookie scope URL. Plain HTTP, plain WS, and non-ChatGPT
// hosts (including api.openai.com) return nil.
func NormalizeChatGPTCookieURL(rawURL *url.URL) *url.URL {
	if rawURL == nil {
		return nil
	}
	scheme := strings.ToLower(strings.TrimSpace(rawURL.Scheme))
	switch scheme {
	case "https":
	case "wss":
		scheme = "https"
	default:
		return nil
	}
	if !IsAllowedChatGPTHost(rawURL.Hostname()) {
		return nil
	}
	normalized := *rawURL
	normalized.Scheme = scheme
	return &normalized
}

// NormalizeChatGPTCookieURLString parses raw and delegates to
// NormalizeChatGPTCookieURL.
func NormalizeChatGPTCookieURLString(raw string) *url.URL {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil
	}
	return NormalizeChatGPTCookieURL(parsed)
}

// IsAllowedChatGPTCookieURL reports whether rawURL is eligible for ChatGPT
// Cloudflare / __oailb cookie storage and replay.
func IsAllowedChatGPTCookieURL(rawURL *url.URL) bool {
	return NormalizeChatGPTCookieURL(rawURL) != nil
}

type chatGPTCookieScopeKey struct {
	accountID int64
	proxyKey  string
}

type chatGPTCookieJarEntry struct {
	jar      *cookiejar.Jar
	lastUsed atomic.Int64
}

// ChatGPTCloudflareCookieRegistry maintains per-(accountID, proxyKey) cookie
// jars for ChatGPT HTTPS and WSS transports. Only allowlisted Cloudflare
// infrastructure cookies and __oailb are ever stored or replayed.
type ChatGPTCloudflareCookieRegistry struct {
	mu         sync.RWMutex
	entries    map[chatGPTCookieScopeKey]*chatGPTCookieJarEntry
	maxEntries int
	idleTTL    time.Duration
}

// NewChatGPTCloudflareCookieRegistry creates an isolated registry instance.
func NewChatGPTCloudflareCookieRegistry() *ChatGPTCloudflareCookieRegistry {
	return &ChatGPTCloudflareCookieRegistry{
		entries:    make(map[chatGPTCookieScopeKey]*chatGPTCookieJarEntry),
		maxEntries: defaultChatGPTCookieMaxEntries,
		idleTTL:    defaultChatGPTCookieIdleTTL,
	}
}

// DefaultChatGPTCloudflareCookieRegistry returns the process-wide scoped
// registry shared between HTTP upstream requests and OpenAI WS handshakes.
// Isolation is strictly enforced by (accountID, normalized proxyKey).
func DefaultChatGPTCloudflareCookieRegistry() *ChatGPTCloudflareCookieRegistry {
	defaultChatGPTCloudflareCookieRegistryOnce.Do(func() {
		defaultChatGPTCloudflareCookieRegistry = NewChatGPTCloudflareCookieRegistry()
	})
	return defaultChatGPTCloudflareCookieRegistry
}

// CookieHeader returns the serialized Cookie header value for the given
// account, proxy, and target URL, or "" when no allowlisted cookies match.
func (r *ChatGPTCloudflareCookieRegistry) CookieHeader(accountID int64, proxyURL string, targetURL *url.URL) string {
	if r == nil || accountID <= 0 {
		return ""
	}
	normalizedURL := NormalizeChatGPTCookieURL(targetURL)
	if normalizedURL == nil {
		return ""
	}
	key := chatGPTCookieScopeKey{
		accountID: accountID,
		proxyKey:  normalizeChatGPTCookieProxyKey(proxyURL),
	}

	r.mu.RLock()
	entry := r.entries[key]
	r.mu.RUnlock()
	if entry == nil || entry.jar == nil {
		return ""
	}
	entry.lastUsed.Store(time.Now().UnixNano())

	cookies := entry.jar.Cookies(normalizedURL)
	if len(cookies) == 0 {
		return ""
	}
	parts := make([]string, 0, len(cookies))
	for _, cookie := range cookies {
		if cookie == nil || !IsAllowedChatGPTCloudflareCookieName(cookie.Name) {
			continue
		}
		if serialized := strings.TrimSpace(cookie.String()); serialized != "" {
			parts = append(parts, serialized)
		}
	}
	return strings.Join(parts, "; ")
}

// CookieHeaderString parses rawURL and delegates to CookieHeader.
func (r *ChatGPTCloudflareCookieRegistry) CookieHeaderString(accountID int64, proxyURL string, rawURL string) string {
	return r.CookieHeader(accountID, proxyURL, NormalizeChatGPTCookieURLString(rawURL))
}

// StoreResponseCookies ingests allowlisted Set-Cookie headers from respHeaders
// into the per-(accountID, proxyKey) jar for targetURL.
func (r *ChatGPTCloudflareCookieRegistry) StoreResponseCookies(accountID int64, proxyURL string, targetURL *url.URL, respHeaders http.Header) {
	if r == nil || accountID <= 0 || len(respHeaders) == 0 {
		return
	}
	normalizedURL := NormalizeChatGPTCookieURL(targetURL)
	if normalizedURL == nil {
		return
	}
	setCookies := respHeaders.Values("Set-Cookie")
	if len(setCookies) == 0 {
		return
	}

	parsed := (&http.Response{Header: http.Header{"Set-Cookie": setCookies}}).Cookies()
	if len(parsed) == 0 {
		return
	}
	allowed := make([]*http.Cookie, 0, len(parsed))
	for _, cookie := range parsed {
		if cookie == nil || !IsAllowedChatGPTCloudflareCookieName(cookie.Name) {
			continue
		}
		allowed = append(allowed, cookie)
	}
	if len(allowed) == 0 {
		return
	}

	key := chatGPTCookieScopeKey{
		accountID: accountID,
		proxyKey:  normalizeChatGPTCookieProxyKey(proxyURL),
	}
	entry := r.getOrCreateEntry(key)
	if entry == nil || entry.jar == nil {
		return
	}
	entry.jar.SetCookies(normalizedURL, allowed)
}

// StoreResponseCookiesString parses rawURL and delegates to StoreResponseCookies.
func (r *ChatGPTCloudflareCookieRegistry) StoreResponseCookiesString(accountID int64, proxyURL string, rawURL string, respHeaders http.Header) {
	r.StoreResponseCookies(accountID, proxyURL, NormalizeChatGPTCookieURLString(rawURL), respHeaders)
}

// ClearAccount removes all stored cookie jars associated with accountID.
func (r *ChatGPTCloudflareCookieRegistry) ClearAccount(accountID int64) {
	if r == nil || accountID <= 0 {
		return
	}
	r.mu.Lock()
	for key := range r.entries {
		if key.accountID == accountID {
			delete(r.entries, key)
		}
	}
	r.mu.Unlock()
}

func (r *ChatGPTCloudflareCookieRegistry) getOrCreateEntry(key chatGPTCookieScopeKey) *chatGPTCookieJarEntry {
	now := time.Now()
	nowUnix := now.UnixNano()

	r.mu.RLock()
	entry := r.entries[key]
	r.mu.RUnlock()
	if entry != nil {
		entry.lastUsed.Store(nowUnix)
		return entry
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if entry = r.entries[key]; entry != nil {
		entry.lastUsed.Store(nowUnix)
		return entry
	}

	r.evictIdleLocked(now)
	r.evictOverLimitLocked()

	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		return nil
	}
	entry = &chatGPTCookieJarEntry{jar: jar}
	entry.lastUsed.Store(nowUnix)
	r.entries[key] = entry
	return entry
}

func (r *ChatGPTCloudflareCookieRegistry) evictIdleLocked(now time.Time) {
	if r.idleTTL <= 0 || len(r.entries) == 0 {
		return
	}
	cutoff := now.Add(-r.idleTTL).UnixNano()
	for key, entry := range r.entries {
		if entry == nil || entry.lastUsed.Load() <= cutoff {
			delete(r.entries, key)
		}
	}
}

func (r *ChatGPTCloudflareCookieRegistry) evictOverLimitLocked() {
	if r.maxEntries <= 0 {
		return
	}
	for len(r.entries) >= r.maxEntries {
		var (
			oldestKey  chatGPTCookieScopeKey
			oldestTime int64
			hasOldest  bool
		)
		for key, entry := range r.entries {
			lastUsed := int64(0)
			if entry != nil {
				lastUsed = entry.lastUsed.Load()
			}
			if !hasOldest || lastUsed < oldestTime {
				hasOldest = true
				oldestKey = key
				oldestTime = lastUsed
			}
		}
		if !hasOldest {
			return
		}
		delete(r.entries, oldestKey)
	}
}

func normalizeChatGPTCookieProxyKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return chatGPTCookieDirectProxyKey
	}
	_, parsed, err := proxyurl.Parse(trimmed)
	if err != nil || parsed == nil {
		return trimmed
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Host = strings.ToLower(parsed.Host)
	parsed.Path = ""
	parsed.RawPath = ""
	parsed.RawQuery = ""
	parsed.Fragment = ""
	parsed.ForceQuery = false
	if hostname := parsed.Hostname(); hostname != "" {
		port := parsed.Port()
		if (parsed.Scheme == "http" && port == "80") || (parsed.Scheme == "https" && port == "443") {
			port = ""
		}
		hostname = strings.ToLower(hostname)
		if port != "" {
			parsed.Host = net.JoinHostPort(hostname, port)
		} else {
			parsed.Host = hostname
		}
	}
	return parsed.String()
}
