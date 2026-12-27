package codexwire

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

type captureConn struct {
	bytes.Buffer
	closed bool
}

func (c *captureConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *captureConn) Close() error                     { c.closed = true; return nil }
func (c *captureConn) LocalAddr() net.Addr              { return dummyAddr("local") }
func (c *captureConn) RemoteAddr() net.Addr             { return dummyAddr("remote") }
func (c *captureConn) SetDeadline(time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }

type dummyAddr string

func (d dummyAddr) Network() string { return string(d) }
func (d dummyAddr) String() string  { return string(d) }

func encodeFrame(frameType, flags byte, streamID uint32, payload []byte) []byte {
	frame := make([]byte, http2FrameHeaderLen+len(payload))
	frame[0] = byte(len(payload) >> 16)
	frame[1] = byte(len(payload) >> 8)
	frame[2] = byte(len(payload))
	frame[3] = frameType
	frame[4] = flags
	binary.BigEndian.PutUint32(frame[5:9], streamID&0x7fffffff)
	copy(frame[http2FrameHeaderLen:], payload)
	return frame
}

func encodeHeaderBlock(t *testing.T, fields []hpack.HeaderField) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, f := range fields {
		if err := enc.WriteField(f); err != nil {
			t.Fatalf("hpack encode %q: %v", f.Name, err)
		}
	}
	return buf.Bytes()
}

func decodeHeaderBlock(t *testing.T, block []byte) []hpack.HeaderField {
	t.Helper()
	var got []hpack.HeaderField
	dec := hpack.NewDecoder(4096, func(f hpack.HeaderField) {
		got = append(got, f)
	})
	if _, err := dec.Write(block); err != nil {
		t.Fatalf("hpack decode: %v", err)
	}
	if err := dec.Close(); err != nil {
		t.Fatalf("hpack decode close: %v", err)
	}
	return got
}

func TestOrderHTTP2HeaderFields(t *testing.T) {
	fields := []hpack.HeaderField{
		{Name: "user-agent", Value: "codex_cli_rs/0.180.0"},
		{Name: ":path", Value: "/backend-api/codex/responses"},
		{Name: "cookie", Value: "a=1"},
		{Name: "authorization", Value: "Bearer t"},
		{Name: ":method", Value: "POST"},
		{Name: "x-unknown", Value: "u"},
		{Name: "content-type", Value: "application/json"},
		{Name: "content-encoding", Value: "zstd"},
		{Name: "cookie", Value: "b=2"},
		{Name: "x-codex-turn-metadata", Value: "{}"},
		{Name: ":scheme", Value: "https"},
		{Name: "accept", Value: "text/event-stream"},
		{Name: ":authority", Value: "chatgpt.com"},
		{Name: "x-client-request-id", Value: "r"},
		{Name: "x-codex-routing-hint", Value: "model=gpt-5.4"},
		{Name: "x-codex-installation-id", Value: "i"},
		{Name: "chatgpt-account-id", Value: "acct"},
		{Name: "originator", Value: "Codex Desktop"},
		{Name: "version", Value: "0.180.0-alpha.5.1"},
		{Name: "x-oai-attestation", Value: "att"},
		{Name: "x-openai-internal-codex-responses-lite", Value: "true"},
		{Name: "accept-encoding", Value: "zstd,gzip"},
		{Name: "content-length", Value: "42"},
	}
	got := OrderHTTP2HeaderFields(fields)
	wantNames := []string{
		":method", ":scheme", ":authority", ":path",
		"version", "x-codex-turn-metadata", "x-oai-attestation",
		"x-openai-internal-codex-responses-lite", "x-codex-routing-hint",
		"x-codex-installation-id", "x-client-request-id", "accept",
		"content-encoding", "content-type", "authorization",
		"chatgpt-account-id", "cookie", "cookie", "originator",
		"user-agent", "accept-encoding", "content-length", "x-unknown",
	}
	var gotNames []string
	for _, f := range got {
		gotNames = append(gotNames, f.Name)
	}
	if !reflect.DeepEqual(gotNames, wantNames) {
		t.Fatalf("header order mismatch\n got: %v\nwant: %v", gotNames, wantNames)
	}
	var cookies []string
	for _, f := range got {
		if f.Name == "cookie" {
			cookies = append(cookies, f.Value)
		}
	}
	if !reflect.DeepEqual(cookies, []string{"a=1", "b=2"}) {
		t.Fatalf("repeated header order not preserved: %v", cookies)
	}
}

func TestReorderHTTP2ConnReencodesFragmentedPaddedHeaders(t *testing.T) {
	fields := []hpack.HeaderField{
		{Name: "user-agent", Value: "codex_cli_rs/0.180.0"},
		{Name: ":path", Value: "/backend-api/codex/responses"},
		{Name: "x-unknown", Value: "u"},
		{Name: "authorization", Value: "Bearer t"},
		{Name: ":method", Value: "POST"},
		{Name: "accept", Value: "text/event-stream"},
		{Name: "cookie", Value: "a=1"},
		{Name: "x-codex-turn-metadata", Value: "{}"},
		{Name: ":scheme", Value: "https"},
		{Name: "cookie", Value: "b=2"},
		{Name: ":authority", Value: "chatgpt.com"},
		{Name: "x-client-request-id", Value: "r"},
	}
	block := encodeHeaderBlock(t, fields)
	split := len(block) / 2
	// HEADERS with PADDED + PRIORITY flags, no END_HEADERS.
	firstPayload := make([]byte, 0, 1+5+split+2)
	firstPayload = append(firstPayload, 2) // pad length
	firstPayload = append(firstPayload, 0, 0, 0, 0, 0)
	firstPayload = append(firstPayload, block[:split]...)
	firstPayload = append(firstPayload, 0, 0) // padding
	headersFrame := encodeFrame(http2FrameHeaders, http2FlagPadded|http2FlagPriority|http2FlagEndStream, 1, firstPayload)
	continuationFrame := encodeFrame(http2FrameContinuation, http2FlagEndHeaders, 1, block[split:])
	dataPayload := []byte("hi")
	dataFrame := encodeFrame(http2FrameData, 0, 1, dataPayload)

	var out captureConn
	conn := NewReorderHTTP2Conn(&out, tls.ConnectionState{})
	wire := append([]byte(nil), http2ClientPreface...)
	wire = append(wire, headersFrame...)
	wire = append(wire, continuationFrame...)
	wire = append(wire, dataFrame...)
	// Exercise arbitrary Write boundaries (one byte at a time).
	for i := 0; i < len(wire); i++ {
		if _, err := conn.Write(wire[i : i+1]); err != nil {
			t.Fatalf("Write at byte %d: %v", i, err)
		}
	}

	raw := out.Bytes()
	if !bytes.HasPrefix(raw, http2ClientPreface) {
		t.Fatalf("missing HTTP/2 client preface, got %q", raw)
	}
	raw = raw[len(http2ClientPreface):]

	if len(raw) < http2FrameHeaderLen {
		t.Fatalf("missing rewritten HEADERS frame")
	}
	if raw[3] != http2FrameHeaders {
		t.Fatalf("first frame type = %d, want HEADERS", raw[3])
	}
	if raw[4] != http2FlagEndStream|http2FlagEndHeaders {
		t.Fatalf("first frame flags = 0x%x, want END_STREAM|END_HEADERS", raw[4])
	}
	if streamID := binary.BigEndian.Uint32(raw[5:9]) & 0x7fffffff; streamID != 1 {
		t.Fatalf("stream ID = %d, want 1", streamID)
	}
	payloadLen := int(raw[0])<<16 | int(raw[1])<<8 | int(raw[2])
	wireBlock := raw[http2FrameHeaderLen : http2FrameHeaderLen+payloadLen]
	decoded := decodeHeaderBlock(t, wireBlock)
	var names []string
	for _, f := range decoded {
		names = append(names, f.Name)
	}
	wantNames := []string{
		":method", ":scheme", ":authority", ":path",
		"x-codex-turn-metadata", "x-client-request-id", "accept",
		"authorization", "cookie", "cookie", "user-agent", "x-unknown",
	}
	if !reflect.DeepEqual(names, wantNames) {
		t.Fatalf("wire header order mismatch\n got: %v\nwant: %v", names, wantNames)
	}
	var cookies []string
	for _, f := range decoded {
		if f.Name == "cookie" {
			cookies = append(cookies, f.Value)
		}
	}
	if !reflect.DeepEqual(cookies, []string{"a=1", "b=2"}) {
		t.Fatalf("cookie order not preserved: %v", cookies)
	}

	rest := raw[http2FrameHeaderLen+payloadLen:]
	if len(rest) != http2FrameHeaderLen+len(dataPayload) {
		t.Fatalf("unexpected trailing frames len=%d", len(rest))
	}
	if rest[3] != http2FrameData || binary.BigEndian.Uint32(rest[5:9])&0x7fffffff != 1 {
		t.Fatalf("second frame changed: type=%d", rest[3])
	}
	if string(rest[http2FrameHeaderLen:]) != string(dataPayload) {
		t.Fatalf("DATA payload changed: %q", rest[http2FrameHeaderLen:])
	}
}

func TestReorderHTTP2ConnRejectsInterleavedHeaderBlock(t *testing.T) {
	var out captureConn
	conn := NewReorderHTTP2Conn(&out, tls.ConnectionState{})
	prefaceAndHeaders := append(append([]byte(nil), http2ClientPreface...),
		encodeFrame(http2FrameHeaders, 0, 1, []byte{0x82})...)
	if _, err := conn.Write(prefaceAndHeaders); err != nil {
		t.Fatalf("initial write: %v", err)
	}
	interleaved := encodeFrame(http2FrameData, 0, 1, []byte("x"))
	if _, err := conn.Write(interleaved); err == nil || !strings.Contains(err.Error(), "interleaved") {
		t.Fatalf("expected interleaved frame error, got %v", err)
	}
}
