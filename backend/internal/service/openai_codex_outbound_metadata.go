package service

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/openai"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	codexFallbackTurnMetadataContextKey = "codex_fallback_turn_metadata"

	codexOSBucketMac     = "mac"
	codexOSBucketWindows = "windows"
	codexOSBucketLinux   = "linux"
)

type codexFallbackTurnMetadata struct {
	accountID           int64
	osBucket            string
	turnID              string
	turnStartedAtUnixMs int64
	installationID      string
	sessionID           string
	threadID            string
	windowID            string
	contextWindowID     string
	resolvedTurnJSON    string
}

func normalizeCodexOSBucket(bucket string) string {
	switch strings.ToLower(strings.TrimSpace(bucket)) {
	case codexOSBucketWindows:
		return codexOSBucketWindows
	case codexOSBucketLinux:
		return codexOSBucketLinux
	default:
		return codexOSBucketMac
	}
}

// classifyKnownCodexUAOSBucket 按与 cluster-gateway/router/codex_ua.go 同源的规则
// 将 User-Agent 归类为 mac / windows / linux 三个 OS 桶；无法识别时返回 false，
// 供不允许猜测平台的下游（如 S2A-CODEX-010 metadata 收敛）使用。
func classifyKnownCodexUAOSBucket(ua string) (string, bool) {
	lower := strings.ToLower(strings.TrimSpace(ua))
	switch {
	case strings.Contains(lower, "windows"), strings.Contains(lower, "win32"), strings.Contains(lower, "win64"):
		return codexOSBucketWindows, true
	case strings.Contains(lower, "ubuntu"), strings.Contains(lower, "linux"), strings.Contains(lower, "debian"), strings.Contains(lower, "fedora"), strings.Contains(lower, "x11"):
		return codexOSBucketLinux, true
	case strings.Contains(lower, "mac os"), strings.Contains(lower, "macos"), strings.Contains(lower, "darwin"), strings.Contains(lower, "macintel"):
		return codexOSBucketMac, true
	default:
		return "", false
	}
}

// classifyCodexUAOSBucket 按与 cluster-gateway/router/codex_ua.go 同源的规则
// 将 User-Agent 归类为 mac / windows / linux 三个 OS 桶，未知一律回落 mac。
func classifyCodexUAOSBucket(ua string) string {
	if bucket, ok := classifyKnownCodexUAOSBucket(ua); ok {
		return bucket
	}
	return codexOSBucketMac
}

// resolveCodexEffectiveOutboundUserAgent 预测当前请求最终生效的出站 User-Agent，
// 使 installation_id 的 OS 分桶与实际出站 User-Agent 的 OS 保持严格一致。
func resolveCodexEffectiveOutboundUserAgent(clientHeaders http.Header, account *Account, forceCodexCLI bool) string {
	overrideUA := ""
	if !forceCodexCLI && account != nil {
		overrideUA = strings.TrimSpace(account.GetOpenAIUserAgent())
	}
	if codexIdentityEnforcement.Load() {
		return resolveCodexOutboundIdentity(overrideUA).userAgent
	}
	candidateUA := ""
	if forceCodexCLI {
		candidateUA = CodexCanonicalUserAgent()
	} else if overrideUA != "" {
		candidateUA = overrideUA
	} else if clientHeaders != nil {
		candidateUA = strings.TrimSpace(clientHeaders.Get("user-agent"))
	}
	if _, pairedUA, ok := openai.PairCodexClientIdentity(candidateUA); ok {
		return pairedUA
	}
	return resolveCodexOutboundIdentity(overrideUA).userAgent
}

func resolveCodexOSBucket(clientHeaders http.Header, account *Account, forceCodexCLI bool) string {
	return classifyCodexUAOSBucket(resolveCodexEffectiveOutboundUserAgent(clientHeaders, account, forceCodexCLI))
}

func (s *OpenAIGatewayService) codexRequestOSBucket(c *gin.Context, account *Account) string {
	var clientHeaders http.Header
	if c != nil && c.Request != nil {
		clientHeaders = c.Request.Header
	}
	forceCodexCLI := s != nil && s.cfg != nil && s.cfg.Gateway.ForceCodexCLI
	return resolveCodexOSBucket(clientHeaders, account, forceCodexCLI)
}

// normalizeCodexInstallationIDValue 对齐官方 vendor/openai-codex 的 UUID 归一化规则：
// 合法 UUID 统一转为 36 字符小写标准串；非 UUID 历史测试值原样保留。
func normalizeCodexInstallationIDValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if parsed, err := uuid.Parse(trimmed); err == nil {
		return parsed.String()
	}
	return trimmed
}

func codexAccountPrimaryOSBucket(account *Account) string {
	return resolveCodexOSBucket(nil, account, false)
}

// codexAccountOSInstallationID 返回 (账号, OS 桶) 级恒定的 x-codex-installation-id（RFC 4122 小写 UUIDv4）：
//  1. 命中账号主 OS 桶（账号自定义 UA 或当前规范出站 UA 对应的 OS 桶）时，优先复用持久化配置的 extra.openai_device_id（合法 UUID 自动小写归一化）；
//  2. 有 OAuth credential namespace 时，按 namespace + ":os:<bucket>" 确定性派生与 OS 绑定的恒定 UUIDv4；
//  3. 仅配置了 openai_device_id 而无 namespace 时，非主 OS 桶基于 device_id + bucket 确定性派生 UUIDv4。
func codexAccountOSInstallationID(account *Account, osBucket string) string {
	if account == nil || !account.UsesOpenAICodexProtocol() {
		return ""
	}
	bucket := normalizeCodexOSBucket(osBucket)
	deviceID := normalizeCodexInstallationIDValue(account.GetOpenAIDeviceID())
	if bucket == codexAccountPrimaryOSBucket(account) && deviceID != "" {
		return deviceID
	}
	if namespace := codexAccountIdentityNamespace(account); namespace != "" {
		return deriveStableUUIDv4("sub2api:codex-installation-id:" + codexAccountIdentityNamespaceVersion + ":" + namespace + ":os:" + bucket)
	}
	if deviceID != "" {
		return deriveStableUUIDv4("sub2api:codex-installation-id:" + codexAccountIdentityNamespaceVersion + ":device:" + deviceID + ":os:" + bucket)
	}
	return ""
}

// codexAccountInstallationID 返回账号主 OS 桶的账号级稳定 x-codex-installation-id。
func codexAccountInstallationID(account *Account) string {
	return codexAccountOSInstallationID(account, codexAccountPrimaryOSBucket(account))
}

func newCodexFallbackTurnID() string {
	if id, err := uuid.NewV7(); err == nil {
		return id.String()
	}
	return uuid.NewString()
}

func stageCodexFallbackTurnMetadata(c *gin.Context, meta *codexFallbackTurnMetadata) {
	if c != nil {
		c.Set(codexFallbackTurnMetadataContextKey, meta)
	}
}

func stagedCodexFallbackTurnMetadata(c *gin.Context, account *Account) *codexFallbackTurnMetadata {
	if c == nil || account == nil {
		return nil
	}
	raw, ok := c.Get(codexFallbackTurnMetadataContextKey)
	if !ok {
		return nil
	}
	meta, ok := raw.(*codexFallbackTurnMetadata)
	if !ok || meta == nil || meta.accountID != account.ID {
		return nil
	}
	return meta
}

func ensureStagedCodexFallbackTurnMetadataForOS(c *gin.Context, account *Account, apiKeyID int64, fallbackSession, osBucket string) *codexFallbackTurnMetadata {
	if account == nil || !account.UsesOpenAICodexProtocol() {
		return nil
	}
	bucket := normalizeCodexOSBucket(osBucket)
	if existing := stagedCodexFallbackTurnMetadata(c, account); existing != nil && existing.osBucket == bucket {
		return existing
	}

	identitySource := codexAccountIdentitySource(c, account)
	var clientHeaders http.Header
	if c != nil && c.Request != nil {
		clientHeaders = c.Request.Header
	}

	rawSession := ""
	rawThread := ""
	rawWindow := ""
	if clientHeaders != nil {
		rawSession = strings.TrimSpace(clientHeaders.Get("session-id"))
		rawThread = strings.TrimSpace(clientHeaders.Get("thread-id"))
		rawWindow = strings.TrimSpace(clientHeaders.Get("x-codex-window-id"))
	}
	if rawSession == "" {
		rawSession = strings.TrimSpace(fallbackSession)
	}
	if rawSession == "" {
		rawSession = newCodexFallbackTurnID()
	}
	if rawThread == "" {
		rawThread = rawSession
	}
	if rawWindow == "" && rawThread != "" {
		rawWindow = rawThread + ":0"
	}

	sessionID := scopeCodexAccountIdentityValueForOS(identitySource, apiKeyID, "session", rawSession, bucket)
	threadID := scopeCodexAccountIdentityValueForOS(identitySource, apiKeyID, "session", rawThread, bucket)
	windowID := scopeCodexAccountIdentityValueForOS(identitySource, apiKeyID, "window", rawWindow, bucket)
	if windowID == "" && threadID != "" {
		windowID = threadID + ":0"
	}

	meta := &codexFallbackTurnMetadata{
		accountID:           account.ID,
		osBucket:            bucket,
		turnID:              newCodexFallbackTurnID(),
		turnStartedAtUnixMs: time.Now().UnixMilli(),
		installationID:      codexAccountOSInstallationID(identitySource, bucket),
		sessionID:           sessionID,
		threadID:            threadID,
		windowID:            windowID,
		contextWindowID:     newCodexFallbackTurnID(),
	}
	stageCodexFallbackTurnMetadata(c, meta)
	return meta
}

func extractTurnIDFromTurnMetadataJSON(rawJSON string) string {
	rawJSON = strings.TrimSpace(rawJSON)
	if rawJSON == "" {
		return ""
	}
	return strings.TrimSpace(gjson.Get(rawJSON, "turn_id").String())
}

func syncExistingTurnMetadataFields(rawJSON, installID, sessionID, threadID, windowID, contextWindowID string) (string, bool) {
	rawJSON = strings.TrimSpace(rawJSON)
	if rawJSON == "" {
		return rawJSON, false
	}
	metadata := map[string]any{}
	if err := json.Unmarshal([]byte(rawJSON), &metadata); err != nil || metadata == nil {
		return rawJSON, false
	}
	changed := false
	if installID = strings.TrimSpace(installID); installID != "" {
		if existing, ok := metadata["installation_id"].(string); !ok || strings.TrimSpace(existing) != installID {
			metadata["installation_id"] = installID
			changed = true
		}
	}
	if sessionID = strings.TrimSpace(sessionID); sessionID != "" {
		if existing, _ := metadata["session_id"].(string); strings.TrimSpace(existing) == "" {
			metadata["session_id"] = sessionID
			changed = true
		}
	}
	if threadID = strings.TrimSpace(threadID); threadID != "" {
		if existing, _ := metadata["thread_id"].(string); strings.TrimSpace(existing) == "" {
			metadata["thread_id"] = threadID
			changed = true
		}
	}
	if windowID = strings.TrimSpace(windowID); windowID != "" {
		if existing, _ := metadata["window_id"].(string); strings.TrimSpace(existing) == "" {
			metadata["window_id"] = windowID
			changed = true
		}
	}
	if _, exists := metadata["window_number"]; !exists {
		metadata["window_number"] = 0
		changed = true
	}
	if contextWindowID = strings.TrimSpace(contextWindowID); contextWindowID != "" {
		if existing, _ := metadata["context_window_id"].(string); strings.TrimSpace(existing) == "" {
			metadata["context_window_id"] = contextWindowID
			changed = true
		}
	}
	if !changed {
		return rawJSON, false
	}
	rebuilt, err := marshalCodexTurnMetadata(metadata)
	if err != nil {
		return rawJSON, false
	}
	return string(rebuilt), true
}

func buildMinimalCodexTurnMetadataJSON(turnID string, startedAtMs int64, installID, sessionID, threadID, windowID, contextWindowID string) (string, bool) {
	turnID = strings.TrimSpace(turnID)
	if turnID == "" {
		turnID = newCodexFallbackTurnID()
	}
	if startedAtMs <= 0 {
		startedAtMs = time.Now().UnixMilli()
	}
	contextWindowID = strings.TrimSpace(contextWindowID)
	if contextWindowID == "" {
		contextWindowID = newCodexFallbackTurnID()
	}
	payload := map[string]any{
		"turn_id":                 turnID,
		"turn_started_at_unix_ms": startedAtMs,
		"window_number":           0,
		"context_window_id":       contextWindowID,
	}
	if v := strings.TrimSpace(installID); v != "" {
		payload["installation_id"] = v
	}
	if v := strings.TrimSpace(sessionID); v != "" {
		payload["session_id"] = v
	}
	if v := strings.TrimSpace(threadID); v != "" {
		payload["thread_id"] = v
	}
	if v := strings.TrimSpace(windowID); v != "" {
		payload["window_id"] = v
	}
	raw, err := marshalCodexTurnMetadata(payload)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

func clientHasInboundTurnMetadataHeader(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return false
	}
	return strings.TrimSpace(c.Request.Header.Get(openAIWSTurnMetadataHeader)) != ""
}

// applyCodexFallbackClientMetadataMap 在非 Codex 入口（客户端未携带安装标识 / window_id / turn_metadata）时，
// 为请求体 client_metadata 补齐最小合规默认值，并确保 installation_id 恒定收敛为 (account, osBucket)。
func applyCodexFallbackClientMetadataMap(c *gin.Context, account *Account, reqBody map[string]any, fallbackSession string) bool {
	var clientHeaders http.Header
	if c != nil && c.Request != nil {
		clientHeaders = c.Request.Header
	}
	return applyCodexFallbackClientMetadataMapForOS(c, account, reqBody, fallbackSession, resolveCodexOSBucket(clientHeaders, account, false))
}

func applyCodexFallbackClientMetadataMapForOS(c *gin.Context, account *Account, reqBody map[string]any, fallbackSession, osBucket string) bool {
	return applyCodexFallbackClientMetadataMapForOSWithOptions(c, account, reqBody, fallbackSession, osBucket, defaultCodexFallbackMetadataOptions())
}

func applyCodexFallbackClientMetadataMapForOSWithOptions(c *gin.Context, account *Account, reqBody map[string]any, fallbackSession, osBucket string, options codexFallbackMetadataOptions) bool {
	stageCodexSyntheticClientMetadata(c, false)
	if reqBody == nil || account == nil || !account.UsesOpenAICodexProtocol() {
		return false
	}
	_, clientMetadataPresent := reqBody["client_metadata"]
	if existing, exists := reqBody["client_metadata"]; exists && existing != nil {
		if _, ok := existing.(map[string]any); !ok {
			if _, okStr := existing.(map[string]string); !okStr {
				return false
			}
		}
	}
	cmSynthesized := codexClientMetadataSynthesizedForFallback(c, clientMetadataPresent && reqBody["client_metadata"] != nil)

	meta := ensureStagedCodexFallbackTurnMetadataForOS(c, account, getAPIKeyIDFromContext(c), fallbackSession, osBucket)
	if meta == nil {
		return false
	}
	alignmentActive := codexSyntheticMetadataAlignmentActive()
	stageCodexSyntheticClientMetadata(c, alignmentActive && cmSynthesized)

	var cm map[string]any
	switch existing := reqBody["client_metadata"].(type) {
	case map[string]any:
		cm = existing
	case map[string]string:
		cm = make(map[string]any, len(existing)+3)
		for k, v := range existing {
			cm[k] = v
		}
	default:
		cm = make(map[string]any, 3)
	}

	changed := false
	if meta.installationID != "" {
		if v, _ := cm["x-codex-installation-id"].(string); strings.TrimSpace(v) != meta.installationID {
			cm["x-codex-installation-id"] = meta.installationID
			changed = true
		}
	}
	sessionID, _ := cm["session_id"].(string)
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" && meta.sessionID != "" {
		cm["session_id"] = meta.sessionID
		sessionID = meta.sessionID
		changed = true
	}
	threadID, _ := cm["thread_id"].(string)
	threadID = strings.TrimSpace(threadID)
	if threadID == "" {
		if sessionID != "" {
			threadID = sessionID
		} else {
			threadID = meta.threadID
		}
		if threadID != "" {
			cm["thread_id"] = threadID
			changed = true
		}
	}
	windowID, _ := cm["x-codex-window-id"].(string)
	windowID = strings.TrimSpace(windowID)
	if windowID == "" {
		if threadID != "" {
			windowID = threadID + ":0"
		} else {
			windowID = meta.windowID
		}
		if windowID != "" {
			cm["x-codex-window-id"] = windowID
			changed = true
		}
	}

	installID, _ := cm["x-codex-installation-id"].(string)
	installID = strings.TrimSpace(installID)
	if installID == "" {
		installID = meta.installationID
	}

	existingTurnJSON, _ := cm[openAIWSTurnMetadataHeader].(string)
	existingTurnJSON = strings.TrimSpace(existingTurnJSON)
	turnID, _ := cm["turn_id"].(string)
	turnID = strings.TrimSpace(turnID)
	if embeddedTurnID := extractTurnIDFromTurnMetadataJSON(existingTurnJSON); embeddedTurnID != "" {
		turnID = embeddedTurnID
	}
	if turnID == "" {
		turnID = meta.turnID
	}
	if v, _ := cm["turn_id"].(string); strings.TrimSpace(v) != turnID && turnID != "" {
		cm["turn_id"] = turnID
		changed = true
	}
	meta.turnID = turnID
	if sessionID != "" {
		meta.sessionID = sessionID
	}
	if threadID != "" {
		meta.threadID = threadID
	}
	if windowID != "" {
		meta.windowID = windowID
	}

	if existingTurnJSON == "" {
		if !clientHasInboundTurnMetadataHeader(c) {
			if boundedTurnJSON, ok := buildMinimalCodexTurnMetadataJSON(turnID, meta.turnStartedAtUnixMs, installID, sessionID, threadID, windowID, meta.contextWindowID); ok {
				bodyTurnJSON := boundedTurnJSON
				if alignmentActive && cmSynthesized && options.allowSamplingRequestID {
					samplingRequestID, predecessors := codexSyntheticSamplingFields(c, options, codexPreviousResponseIDFromMap(reqBody))
					bodyTurnJSON = enrichCodexTurnMetadataJSONWithSampling(boundedTurnJSON, samplingRequestID, predecessors)
				}
				cm[openAIWSTurnMetadataHeader] = bodyTurnJSON
				// Header reuse must stay bounded: never stage sampling fields for
				// applyCodexOutboundFallbackHeadersForOS.
				meta.resolvedTurnJSON = boundedTurnJSON
				changed = true
			}
		}
	} else {
		finalTurnJSON := existingTurnJSON
		if updatedTurn, ok := syncExistingTurnMetadataFields(existingTurnJSON, installID, sessionID, threadID, windowID, meta.contextWindowID); ok {
			cm[openAIWSTurnMetadataHeader] = updatedTurn
			finalTurnJSON = updatedTurn
			changed = true
		}
		meta.resolvedTurnJSON = finalTurnJSON
		if alignmentActive {
			if boundedTurnJSON, _ := stripCodexSyntheticTurnMetadataFields(finalTurnJSON); strings.TrimSpace(boundedTurnJSON) != "" {
				meta.resolvedTurnJSON = boundedTurnJSON
			}
		}
	}
	if changed {
		reqBody["client_metadata"] = cm
	}
	if existingPCK, _ := reqBody["prompt_cache_key"].(string); strings.TrimSpace(existingPCK) == "" && sessionID != "" {
		reqBody["prompt_cache_key"] = sessionID
		changed = true
	}
	return changed
}

// applyCodexFallbackClientMetadataRaw 是 applyCodexFallbackClientMetadataMap 的 raw JSON 字节版本，
// 供 Passthrough 与 WebSocket 热路径复用，避免全量反序列化。
func applyCodexFallbackClientMetadataRaw(c *gin.Context, account *Account, body []byte, fallbackSession string) ([]byte, bool, error) {
	var clientHeaders http.Header
	if c != nil && c.Request != nil {
		clientHeaders = c.Request.Header
	}
	return applyCodexFallbackClientMetadataRawForOS(c, account, body, fallbackSession, resolveCodexOSBucket(clientHeaders, account, false))
}

func applyCodexFallbackClientMetadataRawForOS(c *gin.Context, account *Account, body []byte, fallbackSession, osBucket string) ([]byte, bool, error) {
	return applyCodexFallbackClientMetadataRawForOSWithOptions(c, account, body, fallbackSession, osBucket, defaultCodexFallbackMetadataOptions())
}

func applyCodexFallbackClientMetadataRawForOSWithOptions(c *gin.Context, account *Account, body []byte, fallbackSession, osBucket string, options codexFallbackMetadataOptions) ([]byte, bool, error) {
	stageCodexSyntheticClientMetadata(c, false)
	if len(body) == 0 || account == nil || !account.UsesOpenAICodexProtocol() {
		return body, false, nil
	}
	existingClientMetadata := gjson.GetBytes(body, "client_metadata")
	if existingClientMetadata.Exists() && !existingClientMetadata.IsObject() {
		return body, false, nil
	}
	cmSynthesized := codexClientMetadataSynthesizedForFallback(c, existingClientMetadata.Exists())

	meta := ensureStagedCodexFallbackTurnMetadataForOS(c, account, getAPIKeyIDFromContext(c), fallbackSession, osBucket)
	if meta == nil {
		return body, false, nil
	}
	alignmentActive := codexSyntheticMetadataAlignmentActive()
	stageCodexSyntheticClientMetadata(c, alignmentActive && cmSynthesized)

	next := body
	changed := false

	existingInstall := strings.TrimSpace(gjson.GetBytes(next, "client_metadata.x-codex-installation-id").String())
	if meta.installationID != "" && existingInstall != meta.installationID {
		updated, err := sjson.SetBytes(next, "client_metadata.x-codex-installation-id", meta.installationID)
		if err != nil {
			return body, false, err
		}
		next = updated
		existingInstall = meta.installationID
		changed = true
	}

	existingSession := strings.TrimSpace(gjson.GetBytes(next, "client_metadata.session_id").String())
	if existingSession == "" && meta.sessionID != "" {
		updated, err := sjson.SetBytes(next, "client_metadata.session_id", meta.sessionID)
		if err != nil {
			return body, false, err
		}
		next = updated
		existingSession = meta.sessionID
		changed = true
	}

	existingThread := strings.TrimSpace(gjson.GetBytes(next, "client_metadata.thread_id").String())
	if existingThread == "" {
		fallbackThread := existingSession
		if fallbackThread == "" {
			fallbackThread = meta.threadID
		}
		if fallbackThread != "" {
			updated, err := sjson.SetBytes(next, "client_metadata.thread_id", fallbackThread)
			if err != nil {
				return body, false, err
			}
			next = updated
			existingThread = fallbackThread
			changed = true
		}
	}

	existingWindow := strings.TrimSpace(gjson.GetBytes(next, "client_metadata.x-codex-window-id").String())
	if existingWindow == "" {
		fallbackWindow := meta.windowID
		if fallbackWindow == "" && existingThread != "" {
			fallbackWindow = existingThread + ":0"
		}
		if fallbackWindow != "" {
			updated, err := sjson.SetBytes(next, "client_metadata.x-codex-window-id", fallbackWindow)
			if err != nil {
				return body, false, err
			}
			next = updated
			existingWindow = fallbackWindow
			changed = true
		}
	}

	existingTurn := strings.TrimSpace(gjson.GetBytes(next, "client_metadata."+openAIWSTurnMetadataHeader).String())
	existingTurnID := strings.TrimSpace(gjson.GetBytes(next, "client_metadata.turn_id").String())
	resolvedTurnID := existingTurnID
	if embeddedTurnID := extractTurnIDFromTurnMetadataJSON(existingTurn); embeddedTurnID != "" {
		resolvedTurnID = embeddedTurnID
	}
	if resolvedTurnID == "" {
		resolvedTurnID = meta.turnID
	}
	if resolvedTurnID != "" && existingTurnID != resolvedTurnID {
		updated, err := sjson.SetBytes(next, "client_metadata.turn_id", resolvedTurnID)
		if err != nil {
			return body, false, err
		}
		next = updated
		changed = true
	}
	meta.turnID = resolvedTurnID
	if existingSession != "" {
		meta.sessionID = existingSession
	}
	if existingThread != "" {
		meta.threadID = existingThread
	}
	if existingWindow != "" {
		meta.windowID = existingWindow
	}

	if existingTurn == "" {
		if !clientHasInboundTurnMetadataHeader(c) {
			if boundedTurnJSON, ok := buildMinimalCodexTurnMetadataJSON(resolvedTurnID, meta.turnStartedAtUnixMs, existingInstall, existingSession, existingThread, existingWindow, meta.contextWindowID); ok {
				bodyTurnJSON := boundedTurnJSON
				if alignmentActive && cmSynthesized && options.allowSamplingRequestID {
					samplingRequestID, predecessors := codexSyntheticSamplingFields(c, options, codexPreviousResponseIDFromRaw(next))
					bodyTurnJSON = enrichCodexTurnMetadataJSONWithSampling(boundedTurnJSON, samplingRequestID, predecessors)
				}
				updated, err := sjson.SetBytes(next, "client_metadata."+openAIWSTurnMetadataHeader, bodyTurnJSON)
				if err != nil {
					return body, false, err
				}
				next = updated
				// Header reuse must stay bounded: never stage sampling fields for
				// applyCodexOutboundFallbackHeadersForOS.
				meta.resolvedTurnJSON = boundedTurnJSON
				changed = true
			}
		}
	} else {
		finalTurnJSON := existingTurn
		if updatedTurn, ok := syncExistingTurnMetadataFields(existingTurn, existingInstall, existingSession, existingThread, existingWindow, meta.contextWindowID); ok {
			updated, err := sjson.SetBytes(next, "client_metadata."+openAIWSTurnMetadataHeader, updatedTurn)
			if err != nil {
				return body, false, err
			}
			next = updated
			finalTurnJSON = updatedTurn
			changed = true
		}
		meta.resolvedTurnJSON = finalTurnJSON
		if alignmentActive {
			if boundedTurnJSON, _ := stripCodexSyntheticTurnMetadataFields(finalTurnJSON); strings.TrimSpace(boundedTurnJSON) != "" {
				meta.resolvedTurnJSON = boundedTurnJSON
			}
		}
	}

	if existingPCK := strings.TrimSpace(gjson.GetBytes(next, "prompt_cache_key").String()); existingPCK == "" && existingSession != "" {
		updated, err := sjson.SetBytes(next, "prompt_cache_key", existingSession)
		if err != nil {
			return body, false, err
		}
		next = updated
		changed = true
	}

	return next, changed, nil
}

// applyCodexOutboundFallbackHeaders 在出站头已执行完会话补齐与账号隔离之后、指纹收敛之前调用：
// 1. 强制将 x-codex-installation-id 收敛为 (account, osBucket) 恒定值；
// 2. 缺失 x-codex-window-id 时基于 thread-id 派生 <thread-id>:0；
// 3. 缺失 x-codex-turn-metadata 时合成最小合规 JSON，已有时同步其 installation_id。
func applyCodexOutboundFallbackHeaders(c *gin.Context, account *Account, headers http.Header, isCompact bool) {
	var clientHeaders http.Header
	if c != nil && c.Request != nil {
		clientHeaders = c.Request.Header
	} else {
		clientHeaders = headers
	}
	applyCodexOutboundFallbackHeadersForOS(c, account, headers, isCompact, resolveCodexOSBucket(clientHeaders, account, false))
}

func applyCodexOutboundFallbackHeadersForOS(c *gin.Context, account *Account, headers http.Header, isCompact bool, osBucket string) {
	if headers == nil || account == nil || !account.UsesOpenAICodexProtocol() || isCompact {
		return
	}

	identitySource := codexAccountIdentitySource(c, account)
	installID := codexAccountOSInstallationID(identitySource, osBucket)
	if installID != "" {
		headers.Set("x-codex-installation-id", installID)
	}
	if strings.TrimSpace(headers.Get("session-id")) == "" {
		if staged := stagedCodexFallbackTurnMetadata(c, account); staged != nil && staged.sessionID != "" {
			ensureCodexOutboundSessionHeaders(headers, staged.sessionID)
		}
	}
	if strings.TrimSpace(headers.Get("x-codex-window-id")) == "" {
		if threadID := strings.TrimSpace(headers.Get("thread-id")); threadID != "" {
			headers.Set("x-codex-window-id", threadID+":0")
		}
	}
	alignmentActive := codexSyntheticMetadataAlignmentActive()
	existingTurn := strings.TrimSpace(headers.Get(openAIWSTurnMetadataHeader))
	if existingTurn == "" {
		staged := stagedCodexFallbackTurnMetadata(c, account)
		if staged != nil && strings.TrimSpace(staged.resolvedTurnJSON) != "" {
			reused := staged.resolvedTurnJSON
			if updated, ok := syncExistingTurnMetadataFields(
				reused,
				headers.Get("x-codex-installation-id"),
				headers.Get("session-id"),
				headers.Get("thread-id"),
				headers.Get("x-codex-window-id"),
				staged.contextWindowID,
			); ok {
				reused = updated
			}
			if alignmentActive {
				// Body-embedded turn metadata may legitimately carry sampling
				// fields; the direct header is bounded and must strip them.
				if stripped, _ := stripCodexSyntheticTurnMetadataFields(reused); strings.TrimSpace(stripped) != "" {
					reused = stripped
				}
			}
			headers.Set(openAIWSTurnMetadataHeader, reused)
		} else {
			turnID := ""
			startedAtMs := int64(0)
			contextWindowID := ""
			if staged != nil {
				turnID = staged.turnID
				startedAtMs = staged.turnStartedAtUnixMs
				contextWindowID = staged.contextWindowID
			}
			if turnJSON, ok := buildMinimalCodexTurnMetadataJSON(
				turnID,
				startedAtMs,
				headers.Get("x-codex-installation-id"),
				headers.Get("session-id"),
				headers.Get("thread-id"),
				headers.Get("x-codex-window-id"),
				contextWindowID,
			); ok {
				headers.Set(openAIWSTurnMetadataHeader, turnJSON)
			}
		}
	} else {
		contextWindowID := ""
		if staged := stagedCodexFallbackTurnMetadata(c, account); staged != nil {
			contextWindowID = staged.contextWindowID
		}
		updatedTurn := existingTurn
		changed := false
		if syncedTurn, ok := syncExistingTurnMetadataFields(
			existingTurn,
			installID,
			headers.Get("session-id"),
			headers.Get("thread-id"),
			headers.Get("x-codex-window-id"),
			contextWindowID,
		); ok {
			updatedTurn = syncedTurn
			changed = true
		}
		if alignmentActive {
			if stripped, strippedChanged := stripCodexSyntheticTurnMetadataFields(updatedTurn); strippedChanged {
				updatedTurn = stripped
				changed = true
			}
		}
		if changed {
			headers.Set(openAIWSTurnMetadataHeader, updatedTurn)
		}
	}
}
