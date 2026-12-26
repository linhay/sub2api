package service

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// S2A-CODEX-009: Codex CLI (2c3aa99b28a) adds two client_metadata surface
// features that server-synthesized Codex requests must match:
//  1. top-level client_metadata.originator, matching the final outbound header;
//  2. inside the body-embedded client_metadata["x-codex-turn-metadata"],
//     sampling_request_id (per sampling response.create) and
//     predecessor_response_ids (previous response id when it is a legal resp_ id).
//
// The direct HTTP/WS header x-codex-turn-metadata stays bounded: the two
// internal fields must never leak into it, even when an inbound header carries
// them. Both additions are provenance-gated: only server-synthesized
// client_metadata is extended, client-provided metadata keeps its bytes.

const (
	codexSyntheticClientMetadataContextKey        = "codex_synthetic_client_metadata"
	codexClientMetadataClientProvidedContextKey   = "codex_client_metadata_client_provided"
	codexSyntheticSamplingRequestIDContextKeyRoot = "codex_synthetic_sampling_request_id"
	codexSyntheticMetadataDefaultScope            = "http"
	codexFallbackTurnMetadataSamplingKey          = "sampling_request_id"
	codexFallbackTurnMetadataPredecessorKey       = "predecessor_response_ids"
)

// codexSyntheticMetadataAlignmentEnabled is published from
// gateway.disable_codex_synthetic_metadata_alignment at service construction,
// mirroring codexIdentityEnforcement. Zero value is enabled (opt-out switch).
var codexSyntheticMetadataAlignmentEnabled = func() *atomic.Bool {
	v := &atomic.Bool{}
	v.Store(true)
	return v
}()

// SetCodexSyntheticMetadataAlignmentEnabled publishes the rollback switch for
// S2A-CODEX-009 synthetic metadata alignment.
func SetCodexSyntheticMetadataAlignmentEnabled(enabled bool) {
	codexSyntheticMetadataAlignmentEnabled.Store(enabled)
}

// codexSyntheticMetadataAlignmentActive reports whether the S2A-CODEX-009
// additions are active. Rollback restores the pre-S2A-CODEX-009 fallback bytes.
func codexSyntheticMetadataAlignmentActive() bool {
	return codexSyntheticMetadataAlignmentEnabled.Load()
}

var codexPredecessorResponseIDPattern = regexp.MustCompile(`^resp_(?:[0-9a-f]{32}|[0-9a-f]{48}|[0-9a-f]{50})$`)

type codexFallbackMetadataOptions struct {
	samplingScope          string
	allowSamplingRequestID bool
}

func defaultCodexFallbackMetadataOptions() codexFallbackMetadataOptions {
	return codexFallbackMetadataOptions{
		samplingScope:          codexSyntheticMetadataDefaultScope,
		allowSamplingRequestID: true,
	}
}

func stageCodexSyntheticClientMetadata(c *gin.Context, synthesized bool) {
	if c == nil {
		return
	}
	c.Set(codexSyntheticClientMetadataContextKey, synthesized)
}

// stageCodexClientMetadataClientProvided records whether the original client
// request carried client_metadata before server-side helpers (installation_id,
// account identity, active WS turn metadata) populated the field. Fallback
// provenance uses this rather than presence at fallback entry, because those
// helpers may create client_metadata from scratch.
func stageCodexClientMetadataClientProvided(c *gin.Context, clientProvided bool) {
	if c == nil {
		return
	}
	c.Set(codexClientMetadataClientProvidedContextKey, clientProvided)
}

// stageCodexClientMetadataClientProvidedOnce keeps the first provenance for a
// scope (one HTTP request or one WS turn). Failover retry payloads may already
// carry server-populated client_metadata; they must not flip provenance to
// client-provided on the retry.
func stageCodexClientMetadataClientProvidedOnce(c *gin.Context, scope string, clientProvided bool) {
	if c == nil {
		return
	}
	key := codexClientMetadataClientProvidedContextKey + ":once:" + scope
	if _, ok := c.Get(key); ok {
		return
	}
	c.Set(key, clientProvided)
	stageCodexClientMetadataClientProvided(c, clientProvided)
}

func codexClientMetadataSynthesizedForFallback(c *gin.Context, presentAtFallback bool) bool {
	if c != nil {
		if raw, ok := c.Get(codexClientMetadataClientProvidedContextKey); ok {
			if clientProvided, okBool := raw.(bool); okBool {
				return !clientProvided
			}
		}
	}
	return !presentAtFallback
}

func codexSyntheticClientMetadataRequested(c *gin.Context) bool {
	if c == nil || !codexSyntheticMetadataAlignmentActive() {
		return false
	}
	raw, ok := c.Get(codexSyntheticClientMetadataContextKey)
	if !ok {
		return false
	}
	synthesized, _ := raw.(bool)
	return synthesized
}

// codexSyntheticSamplingRequestID returns a stable UUIDv7 per scope. HTTP
// same-request retries/failover share scope "http"; WS frames use per-turn
// scopes so each response.create gets a fresh id while an account failover
// retry of the same turn keeps the same id.
func codexSyntheticSamplingRequestID(c *gin.Context, scope string) string {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		scope = codexSyntheticMetadataDefaultScope
	}
	if c == nil {
		return newCodexFallbackTurnID()
	}
	key := codexSyntheticSamplingRequestIDContextKeyRoot + ":" + scope
	if raw, ok := c.Get(key); ok {
		if existing, ok := raw.(string); ok && strings.TrimSpace(existing) != "" {
			return strings.TrimSpace(existing)
		}
	}
	id := newCodexFallbackTurnID()
	c.Set(key, id)
	return id
}

func codexPredecessorResponseIDFromString(previousResponseID string) []string {
	trimmed := strings.TrimSpace(previousResponseID)
	if trimmed == "" || !codexPredecessorResponseIDPattern.MatchString(trimmed) {
		return nil
	}
	return []string{trimmed}
}

func codexPreviousResponseIDFromMap(reqBody map[string]any) string {
	if reqBody == nil {
		return ""
	}
	value, _ := reqBody["previous_response_id"].(string)
	return strings.TrimSpace(value)
}

func codexPreviousResponseIDFromRaw(body []byte) string {
	return strings.TrimSpace(gjson.GetBytes(body, "previous_response_id").String())
}

func codexSyntheticSamplingFields(c *gin.Context, options codexFallbackMetadataOptions, previousResponseID string) (string, []string) {
	samplingRequestID := codexSyntheticSamplingRequestID(c, options.samplingScope)
	predecessors := codexPredecessorResponseIDFromString(previousResponseID)
	return samplingRequestID, predecessors
}

// enrichCodexTurnMetadataJSONWithSampling adds S2A-CODEX-009 internal fields to
// a body-embedded turn metadata JSON object. The bounded header builder must
// never call this helper.
func enrichCodexTurnMetadataJSONWithSampling(rawJSON, samplingRequestID string, predecessorResponseIDs []string) string {
	rawJSON = strings.TrimSpace(rawJSON)
	samplingRequestID = strings.TrimSpace(samplingRequestID)
	if rawJSON == "" || samplingRequestID == "" {
		return rawJSON
	}
	updated, err := sjson.Set(rawJSON, codexFallbackTurnMetadataSamplingKey, samplingRequestID)
	if err != nil {
		return rawJSON
	}
	if len(predecessorResponseIDs) > 0 {
		withPredecessors, setErr := sjson.Set(updated, codexFallbackTurnMetadataPredecessorKey, predecessorResponseIDs)
		if setErr == nil {
			updated = withPredecessors
		}
	}
	return updated
}

// stripCodexSyntheticTurnMetadataFields removes S2A-CODEX-009 internal fields
// from a turn metadata JSON object before it is written to a header.
func stripCodexSyntheticTurnMetadataFields(rawJSON string) (string, bool) {
	rawJSON = strings.TrimSpace(rawJSON)
	if rawJSON == "" {
		return rawJSON, false
	}
	metadata := map[string]any{}
	if err := json.Unmarshal([]byte(rawJSON), &metadata); err != nil || metadata == nil {
		return rawJSON, false
	}
	changed := false
	for _, key := range []string{codexFallbackTurnMetadataSamplingKey, codexFallbackTurnMetadataPredecessorKey} {
		if _, exists := metadata[key]; exists {
			delete(metadata, key)
			changed = true
		}
	}
	if !changed {
		return rawJSON, false
	}
	rebuilt, err := marshalCodexTurnMetadata(metadata)
	if err != nil {
		// Fall back to sjson deletions so a malformed key cannot block the header.
		fallback := rawJSON
		for _, key := range []string{codexFallbackTurnMetadataSamplingKey, codexFallbackTurnMetadataPredecessorKey} {
			if next, delErr := sjson.Delete(fallback, key); delErr == nil {
				fallback = next
			}
		}
		return fallback, fallback != rawJSON
	}
	return string(rebuilt), true
}

// syncCodexSyntheticClientMetadataOriginator sets client_metadata.originator
// only for server-synthesized metadata. Synthetic provenance means it is safe to
// converge to the final outbound header value (including account overrides).
func syncCodexSyntheticClientMetadataOriginator(body []byte, originator string, synthetic bool) ([]byte, bool, error) {
	if !synthetic || !codexSyntheticMetadataAlignmentActive() || len(body) == 0 {
		return body, false, nil
	}
	originator = strings.TrimSpace(originator)
	if originator == "" {
		return body, false, nil
	}
	cm := gjson.GetBytes(body, "client_metadata")
	if !cm.Exists() || !cm.IsObject() {
		return body, false, nil
	}
	if strings.TrimSpace(gjson.GetBytes(body, "client_metadata.originator").String()) == originator {
		return body, false, nil
	}
	updated, err := sjson.SetBytes(body, "client_metadata.originator", originator)
	if err != nil {
		return body, false, err
	}
	return updated, true, nil
}

// syncCodexSyntheticOriginatorIntoHTTPRequest reads the current request body,
// syncs client_metadata.originator from the final outbound header, and keeps
// req.Body / ContentLength / GetBody consistent. It must run before request
// compression and after the final originator header is settled.
func syncCodexSyntheticOriginatorIntoHTTPRequest(c *gin.Context, req *http.Request) error {
	if req == nil || !codexSyntheticClientMetadataRequested(c) {
		return nil
	}
	originator := strings.TrimSpace(req.Header.Get("originator"))
	if originator == "" {
		return nil
	}
	var current []byte
	var err error
	if req.GetBody != nil {
		bodyReader, getErr := req.GetBody()
		if getErr != nil {
			return getErr
		}
		current, err = io.ReadAll(bodyReader)
		_ = bodyReader.Close()
	} else if req.Body != nil {
		current, err = io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err == nil {
			req.Body = io.NopCloser(bytes.NewReader(current))
		}
	}
	if err != nil {
		return err
	}
	updated, changed, syncErr := syncCodexSyntheticClientMetadataOriginator(current, originator, true)
	if syncErr != nil || !changed {
		return syncErr
	}
	replaceHTTPRequestBody(req, updated)
	return nil
}

func replaceHTTPRequestBody(req *http.Request, body []byte) {
	if req == nil {
		return
	}
	saved := append([]byte(nil), body...)
	req.Body = io.NopCloser(bytes.NewReader(saved))
	req.ContentLength = int64(len(saved))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(saved)), nil
	}
}
