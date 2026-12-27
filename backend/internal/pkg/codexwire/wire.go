// Package codexwire implements S2A-CODEX-011 wire-level fidelity for the
// Codex Desktop / Codex CLI (rustls + hyper) transport used by OpenAI OAuth
// upstream requests: ordered JSON fields, ordered HTTP/2 headers, ordered
// WebSocket handshake headers, and a rustls-shaped TLS ClientHello.
package codexwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math/rand"
	"net/http"
	"sort"
	"strings"
)

// Codex HTTP/2 header wire order captured from an OAuth-signed Codex Desktop
// request (2026-12-27, chatgpt.com target so trusted-host headers are present).
// Pseudo headers use hyper's :method,:scheme,:authority,:path order. Unknown
// headers are appended in their original order.
var CodexHTTP2HeaderOrder = []string{
	":method",
	":scheme",
	":authority",
	":path",
	"version",
	"x-codex-exclude-stream-fields",
	"x-codex-exclude",
	"x-codex-beta-features",
	"x-codex-window-id",
	"x-codex-turn-metadata",
	"x-oai-attestation",
	"x-openai-internal-codex-responses-lite",
	"x-codex-routing-hint",
	"x-codex-installation-id",
	"x-client-request-id",
	"session-id",
	"thread-id",
	"accept",
	"content-encoding",
	"content-type",
	"authorization",
	"chatgpt-account-id",
	"cookie",
	"originator",
	"user-agent",
	"accept-encoding",
	"content-length",
}

// codexTopLevelKeyOrder is the serialization order of Codex's Responses request
// struct. type/generate are present on WebSocket frames, absent on HTTP.
var codexTopLevelKeyOrder = []string{
	"type",
	"model",
	"stream",
	"input",
	"tools",
	"tool_choice",
	"parallel_tool_calls",
	"reasoning",
	"store",
	"include",
	"prompt_cache_key",
	"text",
	"generate",
	"client_metadata",
}

// Codex Desktop builds body client_metadata as a Rust HashMap, so its JSON key
// order is a randomized permutation on every serialization (observed distinct
// orderings across Desktop processes for HTTP and WS). We therefore shuffle
// client_metadata keys per request instead of emitting a fixed order that would
// itself be a stable fingerprint; field values, including the embedded
// x-codex-turn-metadata JSON string, keep Codex's stable struct order.

// codexTurnMetadataKeyOrder is the key order of x-codex-turn-metadata emitted
// by Codex Desktop (rust serde struct order, captured on HTTP and WS).
var codexTurnMetadataKeyOrder = []string{
	"installation_id",
	"session_id",
	"thread_id",
	"agent_name",
	"turn_id",
	"window_id",
	"window_number",
	"context_window_id",
	"request_kind",
	"history_initialization",
	"root_turn_id",
	"sampling_request_id",
	"predecessor_response_ids",
	"sandbox",
	"sandbox_mode",
	"auto_review_enabled",
	"node_repl_auto_review_required",
	"node_repl_disabled",
	"turn_started_at_unix_ms",
	"analytics_enabled",
	"model",
	"reasoning_effort",
}

type wireHeaderName struct {
	lower     string
	canonical string
}

// CodexWSHandshakeHeaderOrder mirrors the raw HTTP/1.1 WebSocket upgrade header
// order and casing captured from an OAuth-signed Codex Desktop request
// (chatgpt.com host, trusted-host installation id present):
//
//	Host, Connection, Upgrade, Sec-WebSocket-Version, Sec-WebSocket-Key,
//	chatgpt-account-id, authorization, user-agent, originator,
//	x-codex-installation-id, version, x-codex-exclude-stream-fields, ...
var CodexWSHandshakeHeaderOrder = []wireHeaderName{
	{"host", "Host"},
	{"connection", "Connection"},
	{"upgrade", "Upgrade"},
	{"sec-websocket-version", "Sec-WebSocket-Version"},
	{"sec-websocket-key", "Sec-WebSocket-Key"},
	{"chatgpt-account-id", "chatgpt-account-id"},
	{"authorization", "authorization"},
	{"user-agent", "user-agent"},
	{"originator", "originator"},
	{"x-codex-installation-id", "x-codex-installation-id"},
	{"version", "version"},
	{"x-codex-exclude-stream-fields", "x-codex-exclude-stream-fields"},
	{"x-codex-exclude", "x-codex-exclude"},
	{"x-codex-beta-features", "x-codex-beta-features"},
	{"x-client-request-id", "x-client-request-id"},
	{"session-id", "session-id"},
	{"thread-id", "thread-id"},
	{"x-codex-window-id", "x-codex-window-id"},
	{"x-codex-turn-metadata", "x-codex-turn-metadata"},
	{"x-codex-routing-hint", "x-codex-routing-hint"},
	{"x-oai-attestation", "x-oai-attestation"},
	{"openai-beta", "openai-beta"},
	{"x-codex-parent-thread-id", "x-codex-parent-thread-id"},
	{"x-codex-turn-state", "x-codex-turn-state"},
	{"x-openai-memgen-request", "x-openai-memgen-request"},
	{"x-openai-subagent", "x-openai-subagent"},
	{"x-responsesapi-include-timing-metrics", "x-responsesapi-include-timing-metrics"},
	{"traceparent", "traceparent"},
	{"tracestate", "tracestate"},
	{"accept-language", "accept-language"},
	{"sec-websocket-extensions", "sec-websocket-extensions"},
	{"sec-websocket-protocol", "sec-websocket-protocol"},
}

// WSHandshakeHeaderCasing returns the exact wire casing used by Codex Desktop
// for a header name, or its lowercase form for unknown headers.
func WSHandshakeHeaderCasing(lowerName string) string {
	for _, h := range CodexWSHandshakeHeaderOrder {
		if h.lower == lowerName {
			return h.canonical
		}
	}
	return lowerName
}

// WSHandshakeHeaderRank returns the canonical order index for a lower-case
// header name, or a large rank when the header is not in the Codex list.
func WSHandshakeHeaderRank(lowerName string) int {
	for i, h := range CodexWSHandshakeHeaderOrder {
		if h.lower == lowerName {
			return i
		}
	}
	return len(CodexWSHandshakeHeaderOrder) + 1
}

type orderedField struct {
	key string
	raw json.RawMessage
}

type orderedObject struct {
	fields []orderedField
}

func parseOrderedObject(data []byte) (*orderedObject, bool) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, false
	}
	obj := &orderedObject{}
	seen := make(map[string]struct{})
	for dec.More() {
		keyTok, keyErr := dec.Token()
		if keyErr != nil {
			return nil, false
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, false
		}
		if _, dup := seen[key]; dup {
			// Duplicate keys have ambiguous semantics; leave the payload untouched.
			return nil, false
		}
		seen[key] = struct{}{}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		obj.fields = append(obj.fields, orderedField{key: key, raw: raw})
	}
	if _, err := dec.Token(); err != nil {
		return nil, false
	}
	if dec.More() {
		return nil, false
	}
	return obj, true
}

// marshalOrderedObject emits fields ordered by order (known keys first in that
// order, remaining keys in their original order). transform, when non-nil, can
// rewrite a field's raw value before it is emitted.
func marshalOrderedObject(obj *orderedObject, order []string, transform func(key string, raw json.RawMessage) json.RawMessage) []byte {
	byKey := make(map[string]json.RawMessage, len(obj.fields))
	originalKeys := make([]string, 0, len(obj.fields))
	for _, f := range obj.fields {
		byKey[f.key] = f.raw
		originalKeys = append(originalKeys, f.key)
	}
	emitted := make(map[string]struct{}, len(obj.fields))
	var buf bytes.Buffer
	_ = buf.WriteByte('{')
	first := true
	writeField := func(key string) {
		raw := byKey[key]
		if transform != nil {
			raw = transform(key, raw)
		}
		if !first {
			_ = buf.WriteByte(',')
		}
		first = false
		_, _ = buf.Write(encodeJSONString(key))
		_ = buf.WriteByte(':')
		_, _ = buf.Write(raw)
		emitted[key] = struct{}{}
	}
	for _, key := range order {
		if _, ok := byKey[key]; ok {
			writeField(key)
		}
	}
	for _, key := range originalKeys {
		if _, done := emitted[key]; done {
			continue
		}
		writeField(key)
	}
	_ = buf.WriteByte('}')
	return buf.Bytes()
}

func encodeJSONString(s string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func transformCodexClientMetadata(raw json.RawMessage) json.RawMessage {
	obj, ok := parseOrderedObject(raw)
	if !ok {
		return raw
	}
	keys := make([]string, 0, len(obj.fields))
	for _, f := range obj.fields {
		keys = append(keys, f.key)
	}
	order := shuffledStringOrder(keys, raw)
	return marshalOrderedObject(obj, order, func(key string, value json.RawMessage) json.RawMessage {
		if key != "x-codex-turn-metadata" {
			return value
		}
		var embedded string
		if err := json.Unmarshal(value, &embedded); err != nil {
			return value
		}
		reordered, ok := reorderTurnMetadataString(embedded)
		if !ok {
			return value
		}
		return encodeJSONString(reordered)
	})
}

// shuffledStringOrder returns a shuffled copy of keys to mirror Rust HashMap
// serialization order for client_metadata. The permutation is seeded from the
// raw metadata JSON so distinct requests vary while an HTTP retry of the same
// logical request reproduces byte-identical bodies.
func shuffledStringOrder(keys []string, seed []byte) []string {
	out := append([]string(nil), keys...)
	sum := sha256.Sum256(seed)
	rng := rand.New(rand.NewSource(int64(binary.BigEndian.Uint64(sum[:8]))))
	for i := len(out) - 1; i > 0; i-- {
		j := rng.Intn(i + 1)
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func reorderTurnMetadataString(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return raw, false
	}
	obj, ok := parseOrderedObject([]byte(trimmed))
	if !ok {
		return raw, false
	}
	return string(marshalOrderedObject(obj, codexTurnMetadataKeyOrder, nil)), true
}

// ReorderCodexRequestJSON reorders top-level Codex Responses fields,
// client_metadata fields, and the embedded x-codex-turn-metadata JSON string
// into Codex Desktop / serde struct order without touching any other bytes.
// Non-object or malformed inputs are returned unchanged.
func ReorderCodexRequestJSON(data []byte) []byte {
	obj, ok := parseOrderedObject(data)
	if !ok {
		return data
	}
	return marshalOrderedObject(obj, codexTopLevelKeyOrder, func(key string, raw json.RawMessage) json.RawMessage {
		if key != "client_metadata" {
			return raw
		}
		return transformCodexClientMetadata(raw)
	})
}

// ReorderTurnMetadataJSON reorders an x-codex-turn-metadata JSON object into
// Codex Desktop serde key order. Invalid/non-object input is returned unchanged.
func ReorderTurnMetadataJSON(data []byte) []byte {
	obj, ok := parseOrderedObject(data)
	if !ok {
		return data
	}
	return marshalOrderedObject(obj, codexTurnMetadataKeyOrder, nil)
}

// ReorderTurnMetadataHeader rewrites the x-codex-turn-metadata compatibility
// header value in Codex Desktop key order.
func ReorderTurnMetadataHeader(headers http.Header) {
	if headers == nil {
		return
	}
	raw := strings.TrimSpace(headers.Get("x-codex-turn-metadata"))
	if raw == "" {
		return
	}
	reordered, ok := reorderTurnMetadataString(raw)
	if !ok || reordered == raw {
		return
	}
	headers.Set("x-codex-turn-metadata", reordered)
}

// FilterWSHeadersForWire returns sorted lower-case header names to serialize in
// the WebSocket handshake. accept-encoding is intentionally omitted: Codex
// Desktop does not send it on the WS upgrade and coder/websocket would
// otherwise inherit Go's automatic gzip negotiation.
func FilterWSHeadersForWire(headers http.Header) []string {
	names := make([]string, 0, len(headers))
	seen := make(map[string]struct{}, len(headers))
	for name := range headers {
		lower := strings.ToLower(name)
		if lower == "accept-encoding" || lower == "connection" || lower == "upgrade" ||
			lower == "sec-websocket-key" || lower == "sec-websocket-version" || lower == "host" {
			continue
		}
		if _, ok := seen[lower]; ok {
			continue
		}
		seen[lower] = struct{}{}
		names = append(names, lower)
	}
	sort.SliceStable(names, func(i, j int) bool {
		ri, rj := WSHandshakeHeaderRank(names[i]), WSHandshakeHeaderRank(names[j])
		if ri != rj {
			return ri < rj
		}
		return names[i] < names[j]
	})
	return names
}
