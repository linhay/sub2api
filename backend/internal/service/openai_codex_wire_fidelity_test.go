package service

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/codexwire"
	"github.com/stretchr/testify/require"
)

func decodeJSONObjectKeyOrder(t *testing.T, raw []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		t.Fatalf("not a JSON object: %v %v", tok, err)
	}
	var keys []string
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			t.Fatalf("read key: %v", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			t.Fatalf("JSON object key is not a string: %v", keyTok)
		}
		keys = append(keys, key)
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatalf("read value: %v", err)
		}
	}
	return keys
}

func TestApplyCodexHTTPWireFidelityReordersBodyHeadersAndMarksContext(t *testing.T) {
	rawBody := `{"client_metadata":{"thread_id":"t","x-codex-turn-metadata":"{\"model\":\"gpt-5.4\",\"session_id\":\"s\"}","session_id":"s"},"stream":true,"model":"gpt-5.4"}`
	req := httptest.NewRequest(http.MethodPost, "https://chatgpt.com/backend-api/codex/responses", strings.NewReader(rawBody))
	req.Header.Set("x-codex-turn-metadata", `{"model":"gpt-5.4","session_id":"s"}`)

	require.NoError(t, applyCodexHTTPWireFidelity(req))
	require.True(t, codexwire.HTTPFidelityFromContext(req.Context()))
	require.Equal(t, `{"session_id":"s","model":"gpt-5.4"}`, req.Header.Get("x-codex-turn-metadata"))

	gotBody, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	require.Equal(t, []string{"model", "stream", "client_metadata"}, decodeJSONObjectKeyOrder(t, gotBody))
	require.Equal(t, int64(len(gotBody)), req.ContentLength)

	var parsed struct {
		ClientMetadata map[string]any `json:"client_metadata"`
	}
	require.NoError(t, json.Unmarshal(gotBody, &parsed))
	var cmKeys []string
	for k := range parsed.ClientMetadata {
		cmKeys = append(cmKeys, k)
	}
	sort.Strings(cmKeys)
	require.Equal(t, []string{"session_id", "thread_id", "x-codex-turn-metadata"}, cmKeys)
	require.Equal(t, `{"session_id":"s","model":"gpt-5.4"}`, parsed.ClientMetadata["x-codex-turn-metadata"])

	require.NotNil(t, req.GetBody)
	replayed, err := req.GetBody()
	require.NoError(t, err)
	gotReplay, err := io.ReadAll(replayed)
	require.NoError(t, err)
	require.True(t, reflect.DeepEqual(gotBody, gotReplay), "GetBody must replay the exact reordered body")
}
func TestApplyCodexHTTPWireFidelityInvalidBodyStillMarksContext(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "https://chatgpt.com/backend-api/codex/responses", strings.NewReader(`not-json`))
	require.NoError(t, applyCodexHTTPWireFidelity(req))
	require.True(t, codexwire.HTTPFidelityFromContext(req.Context()))
	got, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	require.Equal(t, "not-json", string(got))
	require.Nil(t, req.GetBody)
}

func TestApplyCodexHTTPWireFidelityHandlesNilRequest(t *testing.T) {
	require.NoError(t, applyCodexHTTPWireFidelity(nil))
}
