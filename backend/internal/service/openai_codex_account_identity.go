package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	codexAccountIdentityNamespaceVersion = "v1"
	// codexAccountIdentityMaxTimestampOffsetMs caps the per-account negative
	// timestamp offset applied to preserved UUIDv7 values (0..59,999 ms).
	codexAccountIdentityMaxTimestampOffsetMs int64 = 60_000
)

const codexAccountIdentitySourceContextKey = "openai_codex_account_identity_source"

// prepareCodexAccountIdentitySource resolves credential shadows once per selected
// attempt. The handler reuses gin.Context across failover attempts, so every entry
// point overwrites the staged source before projecting outbound identity.
func (s *OpenAIGatewayService) prepareCodexAccountIdentitySource(ctx context.Context, c *gin.Context, account *Account) (*Account, error) {
	source := account
	if account != nil && account.IsShadow() {
		resolved, err := resolveCredentialAccount(ctx, s.accountRepo, account)
		if err != nil {
			return nil, err
		}
		source = resolved
	}
	if c != nil {
		c.Set(codexAccountIdentitySourceContextKey, source)
	}
	return source, nil
}

func codexAccountIdentitySource(c *gin.Context, fallback *Account) *Account {
	if c != nil {
		if staged, ok := c.Get(codexAccountIdentitySourceContextKey); ok {
			if source, ok := staged.(*Account); ok && source != nil {
				return source
			}
		}
	}
	return fallback
}

// codexClientSessionID returns the client's own session header, before any
// outbound rewrite.
func codexClientSessionID(c *gin.Context) string {
	if c == nil || c.Request == nil {
		return ""
	}
	return extractClientSessionID(c.Request.Header)
}

// codexAccountIdentityNamespace returns a stable, credential-scoped namespace.
// Multiple local rows that use the same ChatGPT account intentionally share the
// same namespace. Setup tokens use an irreversible bearer fingerprint because
// they have no refresh lifecycle or imported account metadata. Refreshable OAuth
// otherwise falls back only to a persistent fingerprint seed: local row IDs are
// deployment-relative and must never become upstream identity.
func codexAccountIdentityNamespace(account *Account) string {
	if account == nil || !account.IsOpenAIOAuthLike() {
		return ""
	}
	if upstreamAccountID := strings.TrimSpace(account.GetChatGPTAccountID()); upstreamAccountID != "" {
		if upstreamUserID := strings.TrimSpace(account.GetCredential("chatgpt_user_id")); upstreamUserID != "" {
			return "chatgpt:" + upstreamAccountID + ":user:" + upstreamUserID
		}
		return "chatgpt:" + upstreamAccountID
	}
	if seed, ok := codexFingerprintSeed(account.Extra); ok {
		return "seed:" + seed
	}
	if account.Type == AccountTypeSetupToken {
		if token := strings.TrimSpace(account.GetOpenAIAccessToken()); token != "" {
			sum := sha256.Sum256([]byte("openai-setup-token:" + token))
			return fmt.Sprintf("setup-token:%x", sum[:16])
		}
	}
	return ""
}

// isolateOpenAIUpstreamSessionID preserves the existing API-key isolation while
// adding the selected OAuth credential namespace. A scheduler failover therefore
// cannot send the same session/conversation identity through two upstream accounts.
func isolateOpenAIUpstreamSessionID(apiKeyID int64, account *Account, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	namespace := codexAccountIdentityNamespace(account)
	if namespace == "" {
		return isolateOpenAISessionID(apiKeyID, raw)
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("u%d:a%s:%s", apiKeyID, namespace, raw)))
	return fmt.Sprintf("%x", sum[:8])
}

func codexAccountIdentityTimestampOffsetMs(namespace string) int64 {
	if namespace == "" || codexAccountIdentityMaxTimestampOffsetMs <= 0 {
		return 0
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf(
		"sub2api:codex-account-identity-offset:%s:%s",
		codexAccountIdentityNamespaceVersion,
		namespace,
	)))
	return int64(binary.BigEndian.Uint64(sum[:8]) % uint64(codexAccountIdentityMaxTimestampOffsetMs))
}

func formatCodexUUIDBytes(b [16]byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		binary.BigEndian.Uint32(b[0:4]),
		binary.BigEndian.Uint16(b[4:6]),
		binary.BigEndian.Uint16(b[6:8]),
		binary.BigEndian.Uint16(b[8:10]),
		b[10:16])
}

const (
	codexAccountIdentityMinValidUUIDv7Ms int64 = 1577836800000 // 2020-01-01T00:00:00Z
	codexAccountIdentityFallbackWindowMs int64 = 7 * 24 * 60 * 60 * 1000
)

func deriveStableUUIDv7(seed string) string {
	return deriveStableUUIDv7WithOffset(seed, 0)
}

func deriveStableUUIDv7WithOffset(seed string, offsetMs int64) string {
	sum := sha256.Sum256([]byte(seed))
	// SP-1114 (R1-2): Never put raw sha256 bytes into UUIDv7's 48-bit Unix ms
	// timestamp (which produces year-7200 timestamps). Anchor deterministically
	// within the recent 7-day window so same-session values remain stable while
	// staying indistinguishable from real Codex CLI UUIDv7 timestamps.
	dayAnchorMs := time.Now().UTC().Truncate(24 * time.Hour).UnixMilli()
	hashOffsetMs := int64(binary.BigEndian.Uint32(sum[:4])) % codexAccountIdentityFallbackWindowMs
	tsMs := dayAnchorMs - hashOffsetMs - offsetMs
	if tsMs < codexAccountIdentityMinValidUUIDv7Ms {
		tsMs = codexAccountIdentityMinValidUUIDv7Ms
	}
	var b [16]byte
	b[0] = byte(tsMs >> 40)
	b[1] = byte(tsMs >> 32)
	b[2] = byte(tsMs >> 24)
	b[3] = byte(tsMs >> 16)
	b[4] = byte(tsMs >> 8)
	b[5] = byte(tsMs)
	copy(b[6:], sum[6:16])
	b[6] = (b[6] & 0x0f) | 0x70 // version 7
	b[8] = (b[8] & 0x3f) | 0x80 // variant RFC 4122
	return formatCodexUUIDBytes(b)
}

func deriveAccountScopedUUIDv7(namespace, seed, raw string) string {
	offsetMs := codexAccountIdentityTimestampOffsetMs(namespace)
	if parsed, err := uuid.Parse(raw); err == nil && parsed.Version() == 7 {
		tsMs := int64(parsed[0])<<40 |
			int64(parsed[1])<<32 |
			int64(parsed[2])<<24 |
			int64(parsed[3])<<16 |
			int64(parsed[4])<<8 |
			int64(parsed[5])
		maxValidMs := time.Now().UTC().Add(24 * time.Hour).UnixMilli()
		if tsMs >= codexAccountIdentityMinValidUUIDv7Ms && tsMs <= maxValidMs {
			shiftedMs := tsMs - offsetMs
			if shiftedMs < codexAccountIdentityMinValidUUIDv7Ms {
				shiftedMs = codexAccountIdentityMinValidUUIDv7Ms
			}
			sum := sha256.Sum256([]byte(seed))
			var b [16]byte
			b[0] = byte(shiftedMs >> 40)
			b[1] = byte(shiftedMs >> 32)
			b[2] = byte(shiftedMs >> 24)
			b[3] = byte(shiftedMs >> 16)
			b[4] = byte(shiftedMs >> 8)
			b[5] = byte(shiftedMs)
			copy(b[6:], sum[:10])
			b[6] = (b[6] & 0x0f) | 0x70 // version 7
			b[8] = (b[8] & 0x3f) | 0x80 // variant RFC 4122
			return formatCodexUUIDBytes(b)
		}
	}
	return deriveStableUUIDv7WithOffset(seed, offsetMs)
}

func scopeCodexAccountIdentityValue(account *Account, apiKeyID int64, kind, raw string) string {
	return scopeCodexAccountIdentityValueForOS(account, apiKeyID, kind, raw, codexAccountPrimaryOSBucket(account))
}

func isSafeCodexHeaderValue(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		b := v[i]
		if (b < 0x20 && b != '\t') || b == 0x7f {
			return false
		}
	}
	return true
}

func isValidCodexWindowNumberSuffix(suffix string) bool {
	if len(suffix) < 2 || suffix[0] != ':' {
		return false
	}
	for i := 1; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return false
		}
	}
	return true
}

func sanitizeCodexOutboundSessionFallback(fallback string) string {
	fallback = strings.TrimSpace(fallback)
	if fallback == "" {
		return ""
	}
	if isSafeCodexHeaderValue(fallback) {
		return fallback
	}
	sum := sha256.Sum256([]byte(fallback))
	return fmt.Sprintf("%x", sum[:16])
}

func scopeCodexAccountIdentityValueForOS(account *Account, apiKeyID int64, kind, raw, osBucket string) string {
	raw = strings.TrimSpace(raw)
	namespace := codexAccountIdentityNamespace(account)
	if raw == "" || namespace == "" {
		return raw
	}
	if kind == "installation" {
		if installID := codexAccountOSInstallationID(account, osBucket); installID != "" {
			return installID
		}
		bucket := normalizeCodexOSBucket(osBucket)
		return deriveStableUUIDv4("sub2api:codex-installation-id:" + codexAccountIdentityNamespaceVersion + ":" + namespace + ":os:" + bucket)
	}
	if kind == "window" {
		if len(raw) > 36 {
			if _, err := uuid.Parse(raw[:36]); err == nil && isSafeCodexHeaderValue(raw[36:]) {
				return scopeCodexAccountIdentityValueForOS(account, apiKeyID, "session", raw[:36], osBucket) + raw[36:]
			}
		}
		if idx := strings.LastIndexByte(raw, ':'); idx > 0 && isValidCodexWindowNumberSuffix(raw[idx:]) {
			return scopeCodexAccountIdentityValueForOS(account, apiKeyID, "session", raw[:idx], osBucket) + raw[idx:]
		}
	}
	seed := fmt.Sprintf(
		"sub2api:codex-account-identity:%s:user:%d:account:%s:kind:%s:value:%s",
		codexAccountIdentityNamespaceVersion,
		apiKeyID,
		namespace,
		kind,
		raw,
	)
	return deriveAccountScopedUUIDv7(namespace, seed, raw)
}

// ensureCodexOutboundSessionHeaders aligns ChatGPT OAuth outbound headers with
// Codex's hyphenated contract (`session-id`, `thread-id`, `x-client-request-id`),
// backfilling missing headers before account identity scoping runs.
func ensureCodexOutboundSessionHeaders(headers http.Header, fallbackSessionID string) {
	if headers == nil {
		return
	}
	sessionID := strings.TrimSpace(headers.Get("session-id"))
	if sessionID == "" {
		if fallback := sanitizeCodexOutboundSessionFallback(fallbackSessionID); fallback != "" {
			headers.Set("session-id", fallback)
			sessionID = fallback
		}
	}
	threadID := strings.TrimSpace(headers.Get("thread-id"))
	if threadID == "" && sessionID != "" {
		headers.Set("thread-id", sessionID)
		threadID = sessionID
	}
	if strings.TrimSpace(headers.Get("x-client-request-id")) == "" && threadID != "" {
		headers.Set("x-client-request-id", threadID)
	}
	if strings.TrimSpace(headers.Get("x-codex-window-id")) == "" && threadID != "" {
		headers.Set("x-codex-window-id", threadID+":0")
	}
}

var codexAccountIdentityFields = []struct {
	name string
	kind string
}{
	{name: "installation_id", kind: "installation"},
	{name: "x-codex-installation-id", kind: "installation"},
	{name: "session_id", kind: "session"},
	{name: "session-id", kind: "session"},
	{name: "thread_id", kind: "session"},
	{name: "thread-id", kind: "session"},
	{name: "parent_thread_id", kind: "session"},
	{name: "x-codex-parent-thread-id", kind: "session"},
	{name: "x-client-request-id", kind: "session"},
	{name: "turn_id", kind: "turn"},
	{name: "turn-id", kind: "turn"},
	{name: "parent_turn_id", kind: "turn"},
	{name: "root_turn_id", kind: "turn"},
	{name: "window_id", kind: "window"},
	{name: "x-codex-window-id", kind: "window"},
	{name: "context_window_id", kind: "context_window"},
}

func applyCodexAccountIdentityFieldsForOS(values map[string]any, account *Account, apiKeyID int64, osBucket string) bool {
	if values == nil || codexAccountIdentityNamespace(account) == "" {
		return false
	}
	changed := false
	for _, field := range codexAccountIdentityFields {
		raw, ok := values[field.name].(string)
		if !ok || strings.TrimSpace(raw) == "" {
			continue
		}
		next := scopeCodexAccountIdentityValueForOS(account, apiKeyID, field.kind, raw, osBucket)
		if next != raw {
			values[field.name] = next
			changed = true
		}
	}
	return changed
}

func applyCodexAccountIdentityEmbeddedMetadataForOS(values map[string]any, account *Account, apiKeyID int64, osBucket string) bool {
	raw, ok := values[openAIWSTurnMetadataHeader].(string)
	if !ok || strings.TrimSpace(raw) == "" {
		return false
	}
	metadata := map[string]any{}
	if err := json.Unmarshal([]byte(raw), &metadata); err != nil || metadata == nil {
		return false
	}
	if !applyCodexAccountIdentityFieldsForOS(metadata, account, apiKeyID, osBucket) {
		return false
	}
	rebuilt, err := marshalCodexTurnMetadata(metadata)
	if err != nil {
		return false
	}
	values[openAIWSTurnMetadataHeader] = string(rebuilt)
	return true
}

// codexPromptCacheKeyKind scopes a prompt_cache_key that names the client's
// session in the session namespace, so it stays equal to the scoped session.
// Codex derives the key from its session-id header, which matches
// client_metadata.session_id except on an ephemeral fork such as thread/sample:
// the fork names itself in the metadata but keeps its parent's header and key.
func codexPromptCacheKeyKind(promptCacheKey, bodySessionID, clientSessionID string) string {
	for _, sessionID := range []string{bodySessionID, clientSessionID} {
		if strings.TrimSpace(sessionID) != "" && promptCacheKey == sessionID {
			return "session"
		}
	}
	return "prompt-cache"
}

func applyCodexAccountIdentityClientMetadataMap(requestBody map[string]any, account *Account, apiKeyID int64, clientSessionID string) bool {
	return applyCodexAccountIdentityClientMetadataMapForOS(requestBody, account, apiKeyID, clientSessionID, codexAccountPrimaryOSBucket(account))
}

func applyCodexAccountIdentityClientMetadataMapForOS(requestBody map[string]any, account *Account, apiKeyID int64, clientSessionID, osBucket string) bool {
	if requestBody == nil || codexAccountIdentityNamespace(account) == "" {
		return false
	}
	changed := false
	clientMetadata, _ := requestBody["client_metadata"].(map[string]any)
	originalBodySessionID := ""
	if clientMetadata != nil {
		originalBodySessionID, _ = clientMetadata["session_id"].(string)
		if applyCodexAccountIdentityFieldsForOS(clientMetadata, account, apiKeyID, osBucket) {
			changed = true
		}
		if applyCodexAccountIdentityEmbeddedMetadataForOS(clientMetadata, account, apiKeyID, osBucket) {
			changed = true
		}
	}
	if raw, ok := requestBody["prompt_cache_key"].(string); ok && strings.TrimSpace(raw) != "" {
		kind := codexPromptCacheKeyKind(raw, originalBodySessionID, clientSessionID)
		next := scopeCodexAccountIdentityValueForOS(account, apiKeyID, kind, raw, osBucket)
		if next != raw {
			requestBody["prompt_cache_key"] = next
			changed = true
		}
	}
	return changed
}

// applyCodexAccountIdentityClientMetadataRaw scopes only the small identity
// subobjects with gjson/sjson. The passthrough hot path never unmarshals the
// potentially multi-megabyte request body.
func applyCodexAccountIdentityClientMetadataRaw(body []byte, account *Account, apiKeyID int64, clientSessionID string) ([]byte, bool, error) {
	return applyCodexAccountIdentityClientMetadataRawForOS(body, account, apiKeyID, clientSessionID, codexAccountPrimaryOSBucket(account))
}

func applyCodexAccountIdentityClientMetadataRawForOS(body []byte, account *Account, apiKeyID int64, clientSessionID, osBucket string) ([]byte, bool, error) {
	if len(body) == 0 || codexAccountIdentityNamespace(account) == "" {
		return body, false, nil
	}
	root := gjson.ParseBytes(body)
	if !root.IsObject() {
		return body, false, nil
	}

	next := body
	changed := false
	originalBodySessionID := ""
	if cm := gjson.GetBytes(body, "client_metadata"); cm.IsObject() {
		clientMetadata := map[string]any{}
		if err := json.Unmarshal([]byte(cm.Raw), &clientMetadata); err != nil {
			return body, false, fmt.Errorf("decode client_metadata for account identity: %w", err)
		}
		originalBodySessionID, _ = clientMetadata["session_id"].(string)
		metadataChanged := applyCodexAccountIdentityFieldsForOS(clientMetadata, account, apiKeyID, osBucket)
		if applyCodexAccountIdentityEmbeddedMetadataForOS(clientMetadata, account, apiKeyID, osBucket) {
			metadataChanged = true
		}
		if metadataChanged {
			raw, err := json.Marshal(clientMetadata)
			if err != nil {
				return body, false, fmt.Errorf("encode account-scoped client_metadata: %w", err)
			}
			var setErr error
			next, setErr = sjson.SetRawBytes(next, "client_metadata", raw)
			if setErr != nil {
				return body, false, fmt.Errorf("splice account-scoped client_metadata: %w", setErr)
			}
			changed = true
		}
	}
	if promptCacheKey := gjson.GetBytes(body, "prompt_cache_key"); promptCacheKey.Type == gjson.String && strings.TrimSpace(promptCacheKey.String()) != "" {
		raw := promptCacheKey.String()
		kind := codexPromptCacheKeyKind(raw, originalBodySessionID, clientSessionID)
		scoped := scopeCodexAccountIdentityValueForOS(account, apiKeyID, kind, raw, osBucket)
		if scoped != raw {
			rewritten, err := sjson.SetBytes(next, "prompt_cache_key", scoped)
			if err != nil {
				return body, false, fmt.Errorf("splice account-scoped prompt_cache_key: %w", err)
			}
			next = rewritten
			changed = true
		}
	}
	return next, changed, nil
}

func applyCodexAccountIdentityHeaders(headers http.Header, account *Account, apiKeyID int64) {
	applyCodexAccountIdentityHeadersForOS(headers, account, apiKeyID, resolveCodexOSBucket(headers, account, false))
}

func applyCodexAccountIdentityHeadersForOS(headers http.Header, account *Account, apiKeyID int64, osBucket string) {
	if headers == nil || codexAccountIdentityNamespace(account) == "" {
		return
	}
	for _, field := range codexAccountIdentityFields {
		// Underscore session/conversation headers are rebuilt separately from the
		// prompt cache key by each request builder.
		if field.name == "session_id" {
			continue
		}
		raw := strings.TrimSpace(headers.Get(field.name))
		if raw != "" {
			headers.Set(field.name, scopeCodexAccountIdentityValueForOS(account, apiKeyID, field.kind, raw, osBucket))
		}
	}
	if raw := strings.TrimSpace(headers.Get(openAIWSTurnMetadataHeader)); raw != "" {
		metadata := map[string]any{}
		if err := json.Unmarshal([]byte(raw), &metadata); err == nil && metadata != nil && applyCodexAccountIdentityFieldsForOS(metadata, account, apiKeyID, osBucket) {
			if rebuilt, err := marshalCodexTurnMetadata(metadata); err == nil {
				headers.Set(openAIWSTurnMetadataHeader, string(rebuilt))
			}
		}
	}
}
