package service

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func newCodexSyntheticMetadataTestContext(t *testing.T) (*gin.Context, *Account) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	acc := &Account{
		ID:          9101,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "acct-synthetic-9101"},
	}
	return c, acc
}

func requireUUIDv7(t *testing.T, raw string) {
	t.Helper()
	parsed, err := uuid.Parse(raw)
	require.NoError(t, err)
	require.Equal(t, uuid.Version(7), parsed.Version())
}

func turnMetadataFromBody(t *testing.T, body []byte) string {
	t.Helper()
	turn := gjson.GetBytes(body, "client_metadata."+openAIWSTurnMetadataHeader)
	require.True(t, turn.Exists(), "body must contain client_metadata.%s", openAIWSTurnMetadataHeader)
	return turn.String()
}

func clientMetadataMap(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	cm, ok := body["client_metadata"].(map[string]any)
	require.True(t, ok, "body client_metadata must be an object")
	return cm
}

func turnMetadataString(t *testing.T, cm map[string]any) string {
	t.Helper()
	raw, ok := cm[openAIWSTurnMetadataHeader].(string)
	require.True(t, ok, "client_metadata.%s must be a string", openAIWSTurnMetadataHeader)
	return raw
}

func TestCodexSyntheticMetadataMapAddsOriginatorAndSamplingBodyOnly(t *testing.T) {
	prev := codexSyntheticMetadataAlignmentEnabled.Load()
	t.Cleanup(func() { codexSyntheticMetadataAlignmentEnabled.Store(prev) })
	SetCodexSyntheticMetadataAlignmentEnabled(true)

	c, acc := newCodexSyntheticMetadataTestContext(t)
	predecessor := "resp_0123456789abcdef0123456789abcdef"
	body := map[string]any{
		"model":                "gpt-5.6-sol",
		"previous_response_id": predecessor,
	}
	require.True(t, applyCodexFallbackClientMetadataMapForOS(c, acc, body, "sess-synthetic-01", codexOSBucketMac))
	require.True(t, codexSyntheticClientMetadataRequested(c))

	cm := clientMetadataMap(t, body)
	_, hasOriginator := cm["originator"]
	require.False(t, hasOriginator, "originator is backfilled from the final outbound header after header finalization")

	turnJSON := turnMetadataString(t, cm)
	requireUUIDv7(t, gjson.Get(turnJSON, "sampling_request_id").String())
	require.Len(t, gjson.Get(turnJSON, "predecessor_response_ids").Array(), 1)
	require.Equal(t, predecessor, gjson.Get(turnJSON, "predecessor_response_ids.0").String())

	// Header fallback must reuse only the bounded turn metadata.
	headers := make(http.Header)
	headers.Set("originator", "codex_cli_rs")
	ensureCodexOutboundSessionHeaders(headers, "sess-synthetic-01")
	applyCodexOutboundFallbackHeadersForOS(c, acc, headers, false, codexOSBucketMac)
	headerTurn := headers.Get(openAIWSTurnMetadataHeader)
	require.NotEmpty(t, headerTurn)
	require.False(t, gjson.Get(headerTurn, "sampling_request_id").Exists())
	require.False(t, gjson.Get(headerTurn, "predecessor_response_ids").Exists())

	// Sync originator from the final header into the synthetic body.
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	rawTurn := turnMetadataFromBody(t, raw)
	synced, changed, err := syncCodexSyntheticClientMetadataOriginator(raw, headers.Get("originator"), true)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, "codex_cli_rs", gjson.GetBytes(synced, "client_metadata.originator").String())
	syncedTurn := turnMetadataFromBody(t, synced)
	require.Equal(t, gjson.Get(rawTurn, "sampling_request_id").String(), gjson.Get(syncedTurn, "sampling_request_id").String())
}

func TestCodexSyntheticMetadataRawSamplingScopeAndPredecessorValidation(t *testing.T) {
	prev := codexSyntheticMetadataAlignmentEnabled.Load()
	t.Cleanup(func() { codexSyntheticMetadataAlignmentEnabled.Store(prev) })
	SetCodexSyntheticMetadataAlignmentEnabled(true)

	c, acc := newCodexSyntheticMetadataTestContext(t)
	validPredecessor := "resp_0123456789abcdef0123456789abcdef0123456789abcdef" // 48 hex
	base := `{"model":"gpt-5.6-sol","previous_response_id":"` + validPredecessor + `"}`

	first, changed, err := applyCodexFallbackClientMetadataRawForOS(c, acc, []byte(base), "sess-synthetic-02", codexOSBucketMac)
	require.NoError(t, err)
	require.True(t, changed)
	firstTurn := turnMetadataFromBody(t, first)
	firstID := gjson.Get(firstTurn, "sampling_request_id").String()
	requireUUIDv7(t, firstID)
	require.Equal(t, validPredecessor, gjson.Get(firstTurn, "predecessor_response_ids.0").String())

	// Same HTTP request/scope reuses the same sampling_request_id across retries.
	retry, _, err := applyCodexFallbackClientMetadataRawForOS(c, acc, []byte(base), "sess-synthetic-02", codexOSBucketMac)
	require.NoError(t, err)
	require.Equal(t, firstID, gjson.Get(turnMetadataFromBody(t, retry), "sampling_request_id").String())

	// A new WS turn scope generates a new sampling_request_id.
	nextTurn, changed, err := applyCodexFallbackClientMetadataRawForOSWithOptions(
		c, acc, []byte(base), "sess-synthetic-02", codexOSBucketMac,
		codexFallbackMetadataOptions{samplingScope: "ws-turn:2", allowSamplingRequestID: true},
	)
	require.NoError(t, err)
	require.True(t, changed)
	nextID := gjson.Get(turnMetadataFromBody(t, nextTurn), "sampling_request_id").String()
	requireUUIDv7(t, nextID)
	require.NotEqual(t, firstID, nextID)

	// Invalid / non-response predecessor ids must not be fabricated.
	for _, invalid := range []string{"", "msg_0123456789abcdef0123456789abcdef", "resp_xyz", "resp_0123456789ABCDEF0123456789abcdef"} {
		c2, acc2 := newCodexSyntheticMetadataTestContext(t)
		raw := `{"model":"gpt-5.6-sol","previous_response_id":"` + invalid + `"}`
		updated, _, err := applyCodexFallbackClientMetadataRawForOS(c2, acc2, []byte(raw), "sess-synthetic-03", codexOSBucketMac)
		require.NoError(t, err)
		turn := turnMetadataFromBody(t, updated)
		require.False(t, gjson.Get(turn, "predecessor_response_ids").Exists(), "invalid predecessor=%q must be omitted", invalid)
	}

	// session.update frames skip sampling fields entirely.
	cSession, accSession := newCodexSyntheticMetadataTestContext(t)
	sessionFrame, _, err := applyCodexFallbackClientMetadataRawForOSWithOptions(
		cSession, accSession, []byte(`{"type":"session.update","model":"gpt-5.6-sol","previous_response_id":"`+validPredecessor+`"}`),
		"sess-synthetic-04", codexOSBucketMac,
		codexFallbackMetadataOptions{samplingScope: "", allowSamplingRequestID: false},
	)
	require.NoError(t, err)
	sessionTurn := turnMetadataFromBody(t, sessionFrame)
	require.False(t, gjson.Get(sessionTurn, "sampling_request_id").Exists())
	require.False(t, gjson.Get(sessionTurn, "predecessor_response_ids").Exists())
}

func TestCodexSyntheticMetadataPreservesClientProvidedMetadataAndStripsHeaderFields(t *testing.T) {
	prev := codexSyntheticMetadataAlignmentEnabled.Load()
	t.Cleanup(func() { codexSyntheticMetadataAlignmentEnabled.Store(prev) })
	SetCodexSyntheticMetadataAlignmentEnabled(true)

	c, acc := newCodexSyntheticMetadataTestContext(t)
	clientTurn := `{"turn_id":"client-turn-1","sampling_request_id":"client-sampling-id","predecessor_response_ids":["resp_0123456789abcdef0123456789abcdef"],"unknown_key":"keep"}`
	body := map[string]any{
		"model": "gpt-5.6-sol",
		"client_metadata": map[string]any{
			"session_id":               "client-session",
			"thread_id":                "client-thread",
			"x-codex-window-id":        "client-thread:0",
			"x-codex-installation-id":  "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
			openAIWSTurnMetadataHeader: clientTurn,
		},
	}
	applyCodexFallbackClientMetadataMapForOS(c, acc, body, "sess-client", codexOSBucketMac)
	require.False(t, codexSyntheticClientMetadataRequested(c), "client-provided client_metadata is not server-synthesized")
	cm := clientMetadataMap(t, body)
	_, hasOriginator := cm["originator"]
	require.False(t, hasOriginator)
	require.Equal(t, "client-sampling-id", gjson.Get(turnMetadataString(t, cm), "sampling_request_id").String())
	require.Equal(t, "keep", gjson.Get(turnMetadataString(t, cm), "unknown_key").String())

	// Incoming direct header carrying internal fields must be stripped (bounded header).
	headers := make(http.Header)
	headers.Set(openAIWSTurnMetadataHeader, clientTurn)
	headers.Set("x-codex-turn-metadata", clientTurn)
	applyCodexOutboundFallbackHeadersForOS(c, acc, headers, false, codexOSBucketMac)
	bounded := headers.Get(openAIWSTurnMetadataHeader)
	require.Equal(t, "client-turn-1", gjson.Get(bounded, "turn_id").String())
	require.Equal(t, "keep", gjson.Get(bounded, "unknown_key").String())
	require.False(t, gjson.Get(bounded, "sampling_request_id").Exists())
	require.False(t, gjson.Get(bounded, "predecessor_response_ids").Exists())

	// Raw path: old CLI body with existing client_metadata (no originator, no sampling fields)
	// stays byte-for-byte free of newly added S2A-CODEX-009 fields.
	cRaw, accRaw := newCodexSyntheticMetadataTestContext(t)
	raw := []byte(`{"model":"gpt-5.6-sol","client_metadata":{"session_id":"client-session","x-codex-installation-id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}}`)
	updated, _, err := applyCodexFallbackClientMetadataRawForOS(cRaw, accRaw, raw, "sess-client", codexOSBucketMac)
	require.NoError(t, err)
	require.False(t, codexSyntheticClientMetadataRequested(cRaw))
	require.False(t, gjson.GetBytes(updated, "client_metadata.originator").Exists())
	unsynced, changed, err := syncCodexSyntheticClientMetadataOriginator(updated, "codex_cli_rs", false)
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, updated, unsynced)
}

func TestCodexSyntheticMetadataRollbackSwitchRestoresOldBehavior(t *testing.T) {
	prev := codexSyntheticMetadataAlignmentEnabled.Load()
	t.Cleanup(func() { codexSyntheticMetadataAlignmentEnabled.Store(prev) })
	SetCodexSyntheticMetadataAlignmentEnabled(false)

	c, acc := newCodexSyntheticMetadataTestContext(t)
	body := map[string]any{
		"model":                "gpt-5.6-sol",
		"previous_response_id": "resp_0123456789abcdef0123456789abcdef",
	}
	require.True(t, applyCodexFallbackClientMetadataMapForOS(c, acc, body, "sess-rollback", codexOSBucketMac))
	require.False(t, codexSyntheticClientMetadataRequested(c))
	cm := clientMetadataMap(t, body)
	turnJSON := turnMetadataString(t, cm)
	require.False(t, gjson.Get(turnJSON, "sampling_request_id").Exists())
	require.False(t, gjson.Get(turnJSON, "predecessor_response_ids").Exists())

	raw, err := json.Marshal(body)
	require.NoError(t, err)
	synced, changed, err := syncCodexSyntheticClientMetadataOriginator(raw, "codex_cli_rs", true)
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, raw, synced)

	// Rollback also restores legacy header behavior (no synthetic stripping).
	headers := make(http.Header)
	headers.Set(openAIWSTurnMetadataHeader, `{"turn_id":"t","sampling_request_id":"legacy-id"}`)
	applyCodexOutboundFallbackHeadersForOS(c, acc, headers, false, codexOSBucketMac)
	require.Equal(t, "legacy-id", gjson.Get(headers.Get(openAIWSTurnMetadataHeader), "sampling_request_id").String())
}

func TestSyncCodexSyntheticOriginatorUpdatesHTTPRequestCarriers(t *testing.T) {
	prev := codexSyntheticMetadataAlignmentEnabled.Load()
	t.Cleanup(func() { codexSyntheticMetadataAlignmentEnabled.Store(prev) })
	SetCodexSyntheticMetadataAlignmentEnabled(true)

	c, acc := newCodexSyntheticMetadataTestContext(t)
	body := []byte(`{"model":"gpt-5.6-sol","prompt_cache_key":"sess-http"}`)
	updated, changed, err := applyCodexFallbackClientMetadataRawForOS(c, acc, body, "sess-http", codexOSBucketMac)
	require.NoError(t, err)
	require.True(t, changed)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://chatgpt.com/backend-api/codex/responses", bytes.NewReader(updated))
	require.NoError(t, err)
	req.Header.Set("originator", "codex_cli_rs")
	require.NoError(t, syncCodexSyntheticOriginatorIntoHTTPRequest(c, req))
	require.Equal(t, int64(len(syncedBodyFromGetBody(t, req))), req.ContentLength)

	got := syncedBodyFromGetBody(t, req)
	require.Equal(t, "codex_cli_rs", gjson.GetBytes(got, "client_metadata.originator").String())
	require.True(t, gjson.Get(turnMetadataFromBody(t, got), "sampling_request_id").Exists())
	readBody, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	require.Equal(t, got, readBody)

	// Repeated sync is idempotent.
	require.NoError(t, syncCodexSyntheticOriginatorIntoHTTPRequest(c, req))
	require.Equal(t, got, syncedBodyFromGetBody(t, req))
}

func syncedBodyFromGetBody(t *testing.T, req *http.Request) []byte {
	t.Helper()
	require.NotNil(t, req)
	require.NotNil(t, req.GetBody)
	bodyReader, err := req.GetBody()
	require.NoError(t, err)
	body, err := io.ReadAll(bodyReader)
	require.NoError(t, err)
	require.NoError(t, bodyReader.Close())
	return body
}

func TestPassthroughBuilderSyncsSyntheticOriginatorFromFinalHeader(t *testing.T) {
	prev := codexSyntheticMetadataAlignmentEnabled.Load()
	t.Cleanup(func() { codexSyntheticMetadataAlignmentEnabled.Store(prev) })
	SetCodexSyntheticMetadataAlignmentEnabled(true)

	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	req.Header.Set("Accept", "application/json")
	c.Request = req
	acc := &Account{
		ID:          9102,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "acct-synthetic-9102"},
	}
	rawBody := []byte(`{"model":"gpt-5.6-sol","prompt_cache_key":"sess-passthrough"}`)
	updatedBody, changed, err := applyCodexFallbackClientMetadataRawForOS(c, acc, rawBody, "sess-passthrough", codexOSBucketMac)
	require.NoError(t, err)
	require.True(t, changed)
	require.False(t, gjson.GetBytes(updatedBody, "client_metadata.originator").Exists())

	svc := &OpenAIGatewayService{}
	upstreamReq, err := svc.buildUpstreamRequestOpenAIPassthrough(c.Request.Context(), c, acc, updatedBody, "tok")
	require.NoError(t, err)
	originator := strings.TrimSpace(upstreamReq.Header.Get("originator"))
	require.NotEmpty(t, originator)
	gotBody := syncedBodyFromGetBody(t, upstreamReq)
	require.Equal(t, originator, gjson.GetBytes(gotBody, "client_metadata.originator").String())
	require.True(t, gjson.Get(turnMetadataFromBody(t, gotBody), "sampling_request_id").Exists())
	headerTurn := upstreamReq.Header.Get(openAIWSTurnMetadataHeader)
	require.False(t, gjson.Get(headerTurn, "sampling_request_id").Exists())
	require.False(t, gjson.Get(headerTurn, "predecessor_response_ids").Exists())
}

func TestCodexSyntheticMetadataProvenanceAcrossServerPopulatedClientMetadata(t *testing.T) {
	prev := codexSyntheticMetadataAlignmentEnabled.Load()
	t.Cleanup(func() { codexSyntheticMetadataAlignmentEnabled.Store(prev) })
	SetCodexSyntheticMetadataAlignmentEnabled(true)

	// Synthetic request: server helper creates client_metadata before fallback
	// (mirrors forward/messages/chat/WS ingress ordering). Provenance must stay
	// server-synthesized and receive sampling fields.
	c, acc := newCodexSyntheticMetadataTestContext(t)
	body := map[string]any{"model": "gpt-5.6-sol"}
	stageCodexClientMetadataClientProvidedOnce(c, codexSyntheticMetadataDefaultScope, false)
	require.True(t, applyCodexClientMetadataForOS(body, acc, codexOSBucketMac))
	require.Contains(t, body, "client_metadata")
	require.True(t, applyCodexFallbackClientMetadataMapForOS(c, acc, body, "sess-staged-01", codexOSBucketMac))
	require.True(t, codexSyntheticClientMetadataRequested(c))
	turnJSON := turnMetadataString(t, clientMetadataMap(t, body))
	requireUUIDv7(t, gjson.Get(turnJSON, "sampling_request_id").String())

	// Client-provided client_metadata that server helper extends stays
	// client-provided: no sampling fields injected.
	c2, acc2 := newCodexSyntheticMetadataTestContext(t)
	body2 := map[string]any{
		"model": "gpt-5.6-sol",
		"client_metadata": map[string]any{
			"session_id": "client-session",
		},
	}
	stageCodexClientMetadataClientProvidedOnce(c2, codexSyntheticMetadataDefaultScope, true)
	applyCodexClientMetadataForOS(body2, acc2, codexOSBucketMac)
	require.True(t, applyCodexFallbackClientMetadataMapForOS(c2, acc2, body2, "sess-staged-02", codexOSBucketMac))
	require.False(t, codexSyntheticClientMetadataRequested(c2))
	turnJSON2 := turnMetadataString(t, clientMetadataMap(t, body2))
	require.False(t, gjson.Get(turnJSON2, "sampling_request_id").Exists())

	// Retry within the same scope keeps the first provenance even when the retry
	// payload already includes server-populated client_metadata.
	c3, acc3 := newCodexSyntheticMetadataTestContext(t)
	stageCodexClientMetadataClientProvidedOnce(c3, "ws-turn:2", false)
	retryBody := map[string]any{
		"model":           "gpt-5.6-sol",
		"client_metadata": map[string]any{"x-codex-installation-id": "server-created"},
	}
	stageCodexClientMetadataClientProvidedOnce(c3, "ws-turn:2", true)
	require.True(t, applyCodexFallbackClientMetadataMapForOSWithOptions(
		c3, acc3, retryBody, "sess-staged-03", codexOSBucketMac,
		codexFallbackMetadataOptions{samplingScope: "ws-turn:2", allowSamplingRequestID: true},
	))
	require.True(t, codexSyntheticClientMetadataRequested(c3))
	retryTurn := turnMetadataString(t, clientMetadataMap(t, retryBody))
	requireUUIDv7(t, gjson.Get(retryTurn, "sampling_request_id").String())
}

func TestCodexSyntheticMetadataAlignmentZeroValueConfigKeepsItEnabled(t *testing.T) {
	var cfg config.Config
	require.False(t, cfg.Gateway.DisableCodexSyntheticMetadataAlignment,
		"zero value must keep synthetic metadata alignment enabled (opt-out switch)")

	prev := codexSyntheticMetadataAlignmentEnabled.Load()
	t.Cleanup(func() { codexSyntheticMetadataAlignmentEnabled.Store(prev) })
	SetCodexSyntheticMetadataAlignmentEnabled(!cfg.Gateway.DisableCodexSyntheticMetadataAlignment)
	require.True(t, codexSyntheticMetadataAlignmentActive())
}
