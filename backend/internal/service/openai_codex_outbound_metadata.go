package service

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const codexFallbackTurnMetadataContextKey = "codex_fallback_turn_metadata"

type codexFallbackTurnMetadata struct {
	accountID           int64
	turnID              string
	turnStartedAtUnixMs int64
	installationID      string
	sessionID           string
	threadID            string
	windowID            string
}

// codexAccountInstallationID 返回账号级稳定的 x-codex-installation-id：
//  1. 优先使用账号持久化配置的 extra.openai_device_id；
//  2. 未配置时，若账号具备可隔离的 OAuth credential namespace，则按 namespace 确定性派生稳定的 UUIDv4，
//     避免非 Codex 入口与未回填 device_id 的 OAuth 账号完全缺失安装标识。
func codexAccountInstallationID(account *Account) string {
	if account == nil || !account.UsesOpenAICodexProtocol() {
		return ""
	}
	if deviceID := strings.TrimSpace(account.GetOpenAIDeviceID()); deviceID != "" {
		return deviceID
	}
	namespace := codexAccountIdentityNamespace(account)
	if namespace == "" {
		return ""
	}
	return deriveStableUUIDv4("sub2api:codex-installation-id:" + codexAccountIdentityNamespaceVersion + ":" + namespace)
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

func ensureStagedCodexFallbackTurnMetadata(c *gin.Context, account *Account, apiKeyID int64, fallbackSession string) *codexFallbackTurnMetadata {
	if account == nil || !account.UsesOpenAICodexProtocol() {
		return nil
	}
	if existing := stagedCodexFallbackTurnMetadata(c, account); existing != nil {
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
	if rawThread == "" {
		rawThread = rawSession
	}
	if rawWindow == "" && rawThread != "" {
		rawWindow = rawThread + ":0"
	}

	sessionID := scopeCodexAccountIdentityValue(identitySource, apiKeyID, "session", rawSession)
	threadID := scopeCodexAccountIdentityValue(identitySource, apiKeyID, "session", rawThread)
	windowID := scopeCodexAccountIdentityValue(identitySource, apiKeyID, "window", rawWindow)
	if windowID == "" && threadID != "" {
		windowID = threadID + ":0"
	}

	meta := &codexFallbackTurnMetadata{
		accountID:           account.ID,
		turnID:              newCodexFallbackTurnID(),
		turnStartedAtUnixMs: time.Now().UnixMilli(),
		installationID:      codexAccountInstallationID(identitySource),
		sessionID:           sessionID,
		threadID:            threadID,
		windowID:            windowID,
	}
	stageCodexFallbackTurnMetadata(c, meta)
	return meta
}

func buildMinimalCodexTurnMetadataJSON(turnID string, startedAtMs int64, installID, sessionID, threadID, windowID string) (string, bool) {
	turnID = strings.TrimSpace(turnID)
	if turnID == "" {
		turnID = newCodexFallbackTurnID()
	}
	if startedAtMs <= 0 {
		startedAtMs = time.Now().UnixMilli()
	}
	payload := map[string]any{
		"turn_id":                 turnID,
		"turn_started_at_unix_ms": startedAtMs,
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
// 为请求体 client_metadata 补齐最小合规默认值，并暂存本轮 turn_id 供出站头复用以保持头体一致。
func applyCodexFallbackClientMetadataMap(c *gin.Context, account *Account, reqBody map[string]any, fallbackSession string) bool {
	if reqBody == nil || account == nil || !account.UsesOpenAICodexProtocol() {
		return false
	}
	if existing, exists := reqBody["client_metadata"]; exists && existing != nil {
		if _, ok := existing.(map[string]any); !ok {
			if _, okStr := existing.(map[string]string); !okStr {
				return false
			}
		}
	}

	meta := ensureStagedCodexFallbackTurnMetadata(c, account, getAPIKeyIDFromContext(c), fallbackSession)
	if meta == nil {
		return false
	}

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
	if v, _ := cm["x-codex-installation-id"].(string); strings.TrimSpace(v) == "" && meta.installationID != "" {
		cm["x-codex-installation-id"] = meta.installationID
		changed = true
	}
	if v, _ := cm["x-codex-window-id"].(string); strings.TrimSpace(v) == "" && meta.windowID != "" {
		cm["x-codex-window-id"] = meta.windowID
		changed = true
	}
	if v, _ := cm[openAIWSTurnMetadataHeader].(string); strings.TrimSpace(v) == "" && !clientHasInboundTurnMetadataHeader(c) {
		installID, _ := cm["x-codex-installation-id"].(string)
		if strings.TrimSpace(installID) == "" {
			installID = meta.installationID
		}
		windowID, _ := cm["x-codex-window-id"].(string)
		if strings.TrimSpace(windowID) == "" {
			windowID = meta.windowID
		}
		if turnJSON, ok := buildMinimalCodexTurnMetadataJSON(meta.turnID, meta.turnStartedAtUnixMs, installID, meta.sessionID, meta.threadID, windowID); ok {
			cm[openAIWSTurnMetadataHeader] = turnJSON
			changed = true
		}
	}
	if changed {
		reqBody["client_metadata"] = cm
	}
	return changed
}

// applyCodexFallbackClientMetadataRaw 是 applyCodexFallbackClientMetadataMap 的 raw JSON 字节版本，
// 供 Passthrough 与 WebSocket 热路径复用，避免全量反序列化。
func applyCodexFallbackClientMetadataRaw(c *gin.Context, account *Account, body []byte, fallbackSession string) ([]byte, bool, error) {
	if len(body) == 0 || account == nil || !account.UsesOpenAICodexProtocol() {
		return body, false, nil
	}
	if cm := gjson.GetBytes(body, "client_metadata"); cm.Exists() && !cm.IsObject() {
		return body, false, nil
	}

	meta := ensureStagedCodexFallbackTurnMetadata(c, account, getAPIKeyIDFromContext(c), fallbackSession)
	if meta == nil {
		return body, false, nil
	}

	next := body
	changed := false

	existingInstall := strings.TrimSpace(gjson.GetBytes(next, "client_metadata.x-codex-installation-id").String())
	if existingInstall == "" && meta.installationID != "" {
		updated, err := sjson.SetBytes(next, "client_metadata.x-codex-installation-id", meta.installationID)
		if err != nil {
			return body, false, err
		}
		next = updated
		existingInstall = meta.installationID
		changed = true
	}

	existingWindow := strings.TrimSpace(gjson.GetBytes(next, "client_metadata.x-codex-window-id").String())
	if existingWindow == "" && meta.windowID != "" {
		updated, err := sjson.SetBytes(next, "client_metadata.x-codex-window-id", meta.windowID)
		if err != nil {
			return body, false, err
		}
		next = updated
		existingWindow = meta.windowID
		changed = true
	}

	existingTurn := strings.TrimSpace(gjson.GetBytes(next, "client_metadata."+openAIWSTurnMetadataHeader).String())
	if existingTurn == "" && !clientHasInboundTurnMetadataHeader(c) {
		if turnJSON, ok := buildMinimalCodexTurnMetadataJSON(meta.turnID, meta.turnStartedAtUnixMs, existingInstall, meta.sessionID, meta.threadID, existingWindow); ok {
			updated, err := sjson.SetBytes(next, "client_metadata."+openAIWSTurnMetadataHeader, turnJSON)
			if err != nil {
				return body, false, err
			}
			next = updated
			changed = true
		}
	}

	return next, changed, nil
}

// applyCodexOutboundFallbackHeaders 在出站头已执行完会话补齐与账号隔离之后、指纹收敛之前调用：
// 1. 缺失 x-codex-installation-id 时补齐账号级稳定安装标识；
// 2. 缺失 x-codex-window-id 时基于 thread-id 派生 <thread-id>:0；
// 3. 缺失 x-codex-turn-metadata 时合成最小合规 JSON（复用正文阶段暂存的 turn_id 与时间戳）。
func applyCodexOutboundFallbackHeaders(c *gin.Context, account *Account, headers http.Header, isCompact bool) {
	if headers == nil || account == nil || !account.UsesOpenAICodexProtocol() || isCompact {
		return
	}

	identitySource := codexAccountIdentitySource(c, account)
	if strings.TrimSpace(headers.Get("x-codex-installation-id")) == "" {
		if installID := codexAccountInstallationID(identitySource); installID != "" {
			headers.Set("x-codex-installation-id", installID)
		}
	}
	if strings.TrimSpace(headers.Get("x-codex-window-id")) == "" {
		if threadID := strings.TrimSpace(headers.Get("thread-id")); threadID != "" {
			headers.Set("x-codex-window-id", threadID+":0")
		}
	}
	if strings.TrimSpace(headers.Get(openAIWSTurnMetadataHeader)) == "" {
		turnID := ""
		startedAtMs := int64(0)
		if staged := stagedCodexFallbackTurnMetadata(c, account); staged != nil {
			turnID = staged.turnID
			startedAtMs = staged.turnStartedAtUnixMs
		}
		if turnJSON, ok := buildMinimalCodexTurnMetadataJSON(
			turnID,
			startedAtMs,
			headers.Get("x-codex-installation-id"),
			headers.Get("session-id"),
			headers.Get("thread-id"),
			headers.Get("x-codex-window-id"),
		); ok {
			headers.Set(openAIWSTurnMetadataHeader, turnJSON)
		}
	}
}
