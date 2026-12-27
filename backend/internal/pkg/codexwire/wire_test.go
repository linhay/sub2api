package codexwire

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func topLevelKeys(t *testing.T, raw []byte) []string {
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

func TestReorderCodexRequestJSONHTTPOrder(t *testing.T) {
	input := []byte(`{"zzz":1,"client_metadata":{"thread_id":"t","x-codex-turn-metadata":"{\"model\":\"gpt-5.4\",\"session_id\":\"s\",\"window_id\":\"w\",\"reasoning_effort\":\"low\",\"sampling_request_id\":\"sam-1\",\"predecessor_response_ids\":[],\"root_turn_id\":\"r\"}","session_id":"s"},"prompt_cache_key":"pk","text":{"verbosity":"low"},"stream":true,"model":"gpt-5.4","input":[{"type":"message"}],"tools":[],"tool_choice":"auto","parallel_tool_calls":true,"reasoning":{"effort":"high"},"store":false,"include":[],"unknown_b":{"x":1}}`)

	got := ReorderCodexRequestJSON(input)
	wantTop := []string{
		"model", "stream", "input", "tools", "tool_choice", "parallel_tool_calls",
		"reasoning", "store", "include", "prompt_cache_key", "text", "client_metadata",
		"zzz", "unknown_b",
	}
	if topKeys := topLevelKeys(t, got); !reflect.DeepEqual(topKeys, wantTop) {
		t.Fatalf("top-level key order mismatch\n got: %v\nwant: %v", topKeys, wantTop)
	}
	var parsed struct {
		ClientMetadata map[string]any `json:"client_metadata"`
	}
	if err := json.Unmarshal(got, &parsed); err != nil {
		t.Fatalf("unmarshal reordered body: %v", err)
	}
	var cmKeys []string
	for k := range parsed.ClientMetadata {
		cmKeys = append(cmKeys, k)
	}
	sort.Strings(cmKeys)
	if !reflect.DeepEqual(cmKeys, []string{"session_id", "thread_id", "x-codex-turn-metadata"}) {
		t.Fatalf("client_metadata keys changed: %v", cmKeys)
	}
	embedded, _ := parsed.ClientMetadata["x-codex-turn-metadata"].(string)
	if embedded != `{"session_id":"s","window_id":"w","root_turn_id":"r","sampling_request_id":"sam-1","predecessor_response_ids":[],"model":"gpt-5.4","reasoning_effort":"low"}` {
		t.Fatalf("embedded turn metadata order mismatch: %s", embedded)
	}
	if string(got) == string(input) {
		t.Fatalf("expected reordered output")
	}
}

func TestShuffledStringOrderPreservesSetAndVaries(t *testing.T) {
	base := []string{"session_id", "turn_id", "root_turn_id", "originator", "x-codex-installation-id", "x-codex-window-id", "x-codex-turn-metadata", "thread_id"}
	orig := append([]string(nil), base...)
	seed := []byte(`{"session_id":"s","turn_id":"t","x-codex-installation-id":"i","thread_id":"th","root_turn_id":"r","originator":"Codex Desktop","x-codex-window-id":"w","x-codex-turn-metadata":"{}"}`)
	seedText := string(seed)
	first := shuffledStringOrder(base, seed)
	requireSame := func(a, b []string) {
		t.Helper()
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("shuffle not deterministic: %v vs %v", a, b)
		}
	}
	requireSame(first, shuffledStringOrder(base, seed))
	seenDifferent := false
	for i := 0; i < 30; i++ {
		got := shuffledStringOrder(base, []byte(seedText+fmt.Sprintf("-%d", i)))
		if len(got) != len(base) {
			t.Fatalf("length changed: %d vs %d", len(got), len(base))
		}
		a := append([]string(nil), got...)
		b := append([]string(nil), base...)
		sort.Strings(a)
		sort.Strings(b)
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("shuffled set mismatch: %v vs %v", a, b)
		}
		if !reflect.DeepEqual(got, base) {
			seenDifferent = true
		}
	}
	if !reflect.DeepEqual(base, orig) {
		t.Fatalf("shuffledStringOrder mutated its input")
	}
	if !seenDifferent {
		t.Fatalf("shuffledStringOrder never varied")
	}
}
func TestReorderCodexRequestJSONWSFirstFrameOrder(t *testing.T) {
	input := []byte(`{"client_metadata":{"session_id":"s"},"generate":true,"prompt_cache_key":"pk","store":false,"input":[],"stream":true,"model":"gpt-5.4","type":"response.create"}`)

	got := string(ReorderCodexRequestJSON(input))
	want := `{"type":"response.create","model":"gpt-5.4","stream":true,"input":[],"store":false,"prompt_cache_key":"pk","generate":true,"client_metadata":{"session_id":"s"}}`
	if got != want {
		t.Fatalf("WS first frame mismatch\n got: %s\nwant: %s", got, want)
	}
}

func TestReorderCodexRequestJSONPreservesUnsupportedInputs(t *testing.T) {
	cases := []string{
		`not-json`,
		`[]`,
		`{"model":"a","model":"b"}`,
		`{"model":"a"} trailing`,
	}
	for _, input := range cases {
		if got := string(ReorderCodexRequestJSON([]byte(input))); got != input {
			t.Errorf("input %q should be preserved, got %q", input, got)
		}
	}
}

func TestReorderTurnMetadataJSONAndHeader(t *testing.T) {
	input := []byte(`{"model":"gpt-5.4","sandbox":"seccomp","session_id":"s","root_turn_id":"r","installation_id":"i","thread_id":"t"}`)
	got := string(ReorderTurnMetadataJSON(input))
	want := `{"installation_id":"i","session_id":"s","thread_id":"t","root_turn_id":"r","sandbox":"seccomp","model":"gpt-5.4"}`
	if got != want {
		t.Fatalf("turn metadata JSON mismatch\n got: %s\nwant: %s", got, want)
	}
	if got := string(ReorderTurnMetadataJSON([]byte(`{"a":1,"a":2}`))); got != `{"a":1,"a":2}` {
		t.Fatalf("duplicate keys must be preserved, got %s", got)
	}

	headers := http.Header{}
	headers.Set("x-codex-turn-metadata", string(input))
	ReorderTurnMetadataHeader(headers)
	if got := headers.Get("x-codex-turn-metadata"); got != want {
		t.Fatalf("turn metadata header mismatch\n got: %s\nwant: %s", got, want)
	}
	if got := headers.Values("x-codex-turn-metadata"); len(got) != 1 {
		t.Fatalf("expected single header value, got %d", len(got))
	}
}

func TestFilterWSHeadersForWire(t *testing.T) {
	headers := http.Header{
		"Authorization":                 {"Bearer t"},
		"ChatGPT-Account-ID":            {"acct"},
		"User-Agent":                    {"Codex Desktop/0.180.0-alpha.5.1"},
		"Originator":                    {"Codex Desktop"},
		"Version":                       {"0.180.0-alpha.5.1"},
		"X-Codex-Installation-Id":       {"i"},
		"X-Codex-Routing-Hint":          {"model=gpt-5.4"},
		"X-Oai-Attestation":             {"att"},
		"OpenAI-Beta":                   {"responses_websockets=2026-02-06"},
		"X-Codex-Window-Id":             {"w"},
		"X-Codex-Turn-Metadata":         {"{}"},
		"X-Codex-Exclude-Stream-Fields": {"delta"},
		"X-Codex-Exclude":               {"a,b"},
		"X-Codex-Beta-Features":         {"f"},
		"X-Client-Request-Id":           {"r"},
		"Session-Id":                    {"s"},
		"Thread-Id":                     {"t"},
		"Sec-WebSocket-Extensions":      {"permessage-deflate"},
		"Accept-Encoding":               {"gzip"},
		"Connection":                    {"Upgrade"},
		"Upgrade":                       {"websocket"},
		"Sec-WebSocket-Key":             {"k"},
		"Sec-WebSocket-Version":         {"13"},
		"Host":                          {"example.com"},
		"X-Unknown-Z":                   {"z"},
		"X-Unknown-A":                   {"a"},
	}
	got := FilterWSHeadersForWire(headers)
	want := []string{
		"chatgpt-account-id", "authorization", "user-agent", "originator",
		"x-codex-installation-id", "version", "x-codex-exclude-stream-fields",
		"x-codex-exclude", "x-codex-beta-features", "x-client-request-id",
		"session-id", "thread-id", "x-codex-window-id", "x-codex-turn-metadata",
		"x-codex-routing-hint", "x-oai-attestation", "openai-beta",
		"sec-websocket-extensions", "x-unknown-a", "x-unknown-z",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FilterWSHeadersForWire mismatch\n got: %v\nwant: %v", got, want)
	}
}

func TestBuildWSHandshakeRequestMatchesDesktopOrderAndCasing(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "wss://chatgpt.com/backend-api/codex/responses", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Authorization", "Bearer token")
	req.Header.Set("ChatGPT-Account-ID", "acct")
	req.Header.Set("User-Agent", "codex_cli_rs/0.180.0")
	req.Header.Set("Version", "0.180.0")
	req.Header.Set("Originator", "codex_cli_rs")
	req.Header.Set("OpenAI-Beta", "responses_websockets=2026-02-06")
	req.Header.Set("X-Codex-Turn-Metadata", `{"session_id":"s"}`)
	req.Header.Set("X-Codex-Exclude-Stream-Fields", "delta")
	req.Header.Set("X-Codex-Exclude", "tools")
	req.Header.Set("X-Codex-Beta-Features", "remote_compaction_v2")
	req.Header.Set("X-Client-Request-Id", "req-1")
	req.Header.Set("Session-Id", "s")
	req.Header.Set("Thread-Id", "t")
	req.Header.Set("X-Codex-Window-Id", "w")
	req.Header.Set("X-Codex-Installation-Id", "i")
	req.Header.Set("X-Codex-Routing-Hint", "model=gpt-5.4")
	req.Header.Set("X-Oai-Attestation", "att")
	req.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("X-Unknown-Z", "z")
	req.Header.Set("X-Unknown-A", "a")

	got := string(buildWSHandshakeRequest(req))
	want := strings.Join([]string{
		"GET /backend-api/codex/responses HTTP/1.1",
		"Host: chatgpt.com",
		"Connection: Upgrade",
		"Upgrade: websocket",
		"Sec-WebSocket-Version: 13",
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
		"chatgpt-account-id: acct",
		"authorization: Bearer token",
		"user-agent: codex_cli_rs/0.180.0",
		"originator: codex_cli_rs",
		"x-codex-installation-id: i",
		"version: 0.180.0",
		"x-codex-exclude-stream-fields: delta",
		"x-codex-exclude: tools",
		"x-codex-beta-features: remote_compaction_v2",
		"x-client-request-id: req-1",
		"session-id: s",
		"thread-id: t",
		"x-codex-window-id: w",
		`x-codex-turn-metadata: {"session_id":"s"}`,
		"x-codex-routing-hint: model=gpt-5.4",
		"x-oai-attestation: att",
		"openai-beta: responses_websockets=2026-02-06",
		"sec-websocket-extensions: permessage-deflate",
		"x-unknown-a: a",
		"x-unknown-z: z",
		"",
		"",
	}, "\r\n")
	if got != want {
		t.Fatalf("handshake request mismatch\n got:\n%s\nwant:\n%s", got, want)
	}
	if strings.Contains(strings.ToLower(got), "accept-encoding") {
		t.Fatalf("websocket handshake must not carry accept-encoding: %s", got)
	}
}
