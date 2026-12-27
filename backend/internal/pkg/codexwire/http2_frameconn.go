package codexwire

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	http2FrameHeaderLen  = 9
	http2MaxFramePayload = 16 << 10

	http2FrameData         = 0x0
	http2FrameHeaders      = 0x1
	http2FrameContinuation = 0x9

	http2FlagEndStream  = 0x1
	http2FlagEndHeaders = 0x4
	http2FlagPadded     = 0x8
	http2FlagPriority   = 0x20
)

var http2ClientPreface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

// ReorderHTTP2Conn sits between x/net/http2.Transport and the TLS connection.
// It re-encodes outbound HEADERS blocks so the wire order of pseudo and regular
// headers matches Codex Desktop (hyper), while leaving all other frames and the
// entire read path untouched.
//
// x/net/http2 encodes headers with a sorted map and fixed pseudo-header order;
// there is no public hook to change it. Decoding and re-encoding the outbound
// HPACK blocks keeps the transport's framing, flow control, pooling and
// streaming intact. HPACK encoder and decoder state are both scoped to this
// connection and remain synchronized because every outbound header block is
// decoded and re-encoded exactly once.
type ReorderHTTP2Conn struct {
	conn     net.Conn
	tlsState tls.ConnectionState

	writeMu sync.Mutex
	pending []byte
	started bool

	pendingHeaders bool
	hdrStreamID    uint32
	hdrFlags       byte
	hdrBlock       []byte

	decoder *hpack.Decoder
	decoded []hpack.HeaderField

	headerEncoder *hpack.Encoder
	headerBuf     bytes.Buffer
	framer        *http2.Framer
}

// NewReorderHTTP2Conn wraps conn with outbound HTTP/2 header reordering.
// tlsState is reported to x/net/http2.Transport via ConnectionState.
func NewReorderHTTP2Conn(conn net.Conn, tlsState tls.ConnectionState) *ReorderHTTP2Conn {
	c := &ReorderHTTP2Conn{conn: conn, tlsState: tlsState}
	c.decoder = hpack.NewDecoder(4096, func(f hpack.HeaderField) {
		c.decoded = append(c.decoded, f)
	})
	c.headerEncoder = hpack.NewEncoder(&c.headerBuf)
	c.headerEncoder.SetMaxDynamicTableSizeLimit(4096)
	c.framer = http2.NewFramer(conn, nil)
	return c
}

// ConnectionState exposes the TLS state of the wrapped connection to
// x/net/http2.Transport (it calls ConnectionState on returned dial conns).
func (c *ReorderHTTP2Conn) ConnectionState() tls.ConnectionState { return c.tlsState }

func (c *ReorderHTTP2Conn) Read(p []byte) (int, error) { return c.conn.Read(p) }

func (c *ReorderHTTP2Conn) Close() error { return c.conn.Close() }

func (c *ReorderHTTP2Conn) LocalAddr() net.Addr { return c.conn.LocalAddr() }

func (c *ReorderHTTP2Conn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

func (c *ReorderHTTP2Conn) SetDeadline(t time.Time) error { return c.conn.SetDeadline(t) }

func (c *ReorderHTTP2Conn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }

func (c *ReorderHTTP2Conn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

func (c *ReorderHTTP2Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.pending = append(c.pending, p...)
	for {
		if !c.started {
			if len(c.pending) < len(http2ClientPreface) {
				if !bytes.HasPrefix(http2ClientPreface, c.pending) {
					return 0, errors.New("codexwire: inbound bytes before HTTP/2 client preface")
				}
				return len(p), nil
			}
			if !bytes.Equal(c.pending[:len(http2ClientPreface)], http2ClientPreface) {
				return 0, errors.New("codexwire: invalid HTTP/2 client preface")
			}
			if _, err := c.conn.Write(http2ClientPreface); err != nil {
				return 0, err
			}
			c.pending = c.pending[len(http2ClientPreface):]
			c.started = true
		}
		if len(c.pending) < http2FrameHeaderLen {
			return len(p), nil
		}
		payloadLen := int(c.pending[0])<<16 | int(c.pending[1])<<8 | int(c.pending[2])
		frameLen := http2FrameHeaderLen + payloadLen
		if len(c.pending) < frameLen {
			return len(p), nil
		}
		frame := append([]byte(nil), c.pending[:frameLen]...)
		c.pending = c.pending[frameLen:]
		if err := c.processFrame(frame); err != nil {
			return 0, err
		}
	}
}

func (c *ReorderHTTP2Conn) processFrame(frame []byte) error {
	frameType := frame[3]
	flags := frame[4]
	streamID := binary.BigEndian.Uint32(frame[5:9]) & 0x7fffffff
	payload := frame[http2FrameHeaderLen:]

	if c.pendingHeaders {
		if frameType != http2FrameContinuation || streamID != c.hdrStreamID {
			return fmt.Errorf("codexwire: interleaved HTTP/2 frame %d during header block for stream %d", frameType, c.hdrStreamID)
		}
		c.hdrBlock = append(c.hdrBlock, payload...)
		if flags&http2FlagEndHeaders != 0 {
			c.pendingHeaders = false
			return c.rewriteHeaderBlock(c.hdrStreamID, c.hdrFlags, c.hdrBlock)
		}
		return nil
	}

	switch frameType {
	case http2FrameHeaders:
		block, err := stripH2HeaderPadding(payload, flags)
		if err != nil {
			return err
		}
		if flags&http2FlagEndHeaders == 0 {
			c.pendingHeaders = true
			c.hdrStreamID = streamID
			c.hdrFlags = flags & http2FlagEndStream
			c.hdrBlock = append(c.hdrBlock[:0], block...)
			return nil
		}
		return c.rewriteHeaderBlock(streamID, flags, block)
	case http2FrameContinuation:
		return errors.New("codexwire: unexpected HTTP/2 CONTINUATION frame")
	default:
		return c.writeRawFrame(frame)
	}
}

func stripH2HeaderPadding(payload []byte, flags byte) ([]byte, error) {
	p := payload
	if flags&http2FlagPadded != 0 {
		if len(p) == 0 {
			return nil, errors.New("codexwire: padded HEADERS frame missing pad length")
		}
		padLen := int(p[0])
		p = p[1:]
		if padLen > len(p) {
			return nil, errors.New("codexwire: invalid HEADERS padding")
		}
		p = p[:len(p)-padLen]
	}
	if flags&http2FlagPriority != 0 {
		if len(p) < 5 {
			return nil, errors.New("codexwire: priority HEADERS frame too short")
		}
		p = p[5:]
	}
	return p, nil
}

func (c *ReorderHTTP2Conn) writeRawFrame(frame []byte) error {
	_, err := c.conn.Write(frame)
	return err
}

func (c *ReorderHTTP2Conn) rewriteHeaderBlock(streamID uint32, flags byte, block []byte) error {
	c.decoded = c.decoded[:0]
	if _, err := c.decoder.Write(block); err != nil {
		return fmt.Errorf("codexwire: decode HTTP/2 headers: %w", err)
	}
	if err := c.decoder.Close(); err != nil {
		return fmt.Errorf("codexwire: finish HTTP/2 headers: %w", err)
	}
	ordered := OrderHTTP2HeaderFields(c.decoded)
	c.headerBuf.Reset()
	for _, f := range ordered {
		if err := c.headerEncoder.WriteField(f); err != nil {
			return fmt.Errorf("codexwire: encode HTTP/2 headers: %w", err)
		}
	}
	encoded := append([]byte(nil), c.headerBuf.Bytes()...)
	return c.writeHeaderBlock(streamID, flags&http2FlagEndStream != 0, encoded)
}

func (c *ReorderHTTP2Conn) writeHeaderBlock(streamID uint32, endStream bool, block []byte) error {
	if len(block) == 0 {
		return c.framer.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      streamID,
			BlockFragment: nil,
			EndStream:     endStream,
			EndHeaders:    true,
		})
	}
	first := true
	for len(block) > 0 {
		chunk := block
		if len(chunk) > http2MaxFramePayload {
			chunk = block[:http2MaxFramePayload]
		}
		block = block[len(chunk):]
		endHeaders := len(block) == 0
		if first {
			if err := c.framer.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      streamID,
				BlockFragment: chunk,
				EndStream:     endStream,
				EndHeaders:    endHeaders,
			}); err != nil {
				return err
			}
			first = false
			continue
		}
		if err := c.framer.WriteContinuation(streamID, endHeaders, chunk); err != nil {
			return err
		}
	}
	return nil
}

// OrderHTTP2HeaderFields returns fields in Codex Desktop wire order:
// pseudo headers in :method,:scheme,:authority,:path order (other pseudo
// headers keep original order), then regular headers by CodexHTTP2HeaderOrder,
// then unknown headers in their original order. Repeated fields keep their
// relative order.
func OrderHTTP2HeaderFields(fields []hpack.HeaderField) []hpack.HeaderField {
	buckets := make(map[string][]hpack.HeaderField, len(fields))
	order := make([]string, 0, len(fields))
	for _, f := range fields {
		if _, ok := buckets[f.Name]; !ok {
			order = append(order, f.Name)
		}
		buckets[f.Name] = append(buckets[f.Name], f)
	}
	emitNames := make([]string, 0, len(order))
	seen := make(map[string]struct{}, len(order))
	for _, name := range CodexHTTP2HeaderOrder {
		if _, ok := buckets[name]; ok {
			emitNames = append(emitNames, name)
			seen[name] = struct{}{}
		}
	}
	// Any remaining pseudo headers (uncommon) must precede regular headers.
	for _, name := range order {
		if _, done := seen[name]; done || !isPseudoHeader(name) {
			continue
		}
		emitNames = append(emitNames, name)
		seen[name] = struct{}{}
	}
	for _, name := range order {
		if _, done := seen[name]; done {
			continue
		}
		emitNames = append(emitNames, name)
		seen[name] = struct{}{}
	}
	out := make([]hpack.HeaderField, 0, len(fields))
	for _, name := range emitNames {
		out = append(out, buckets[name]...)
	}
	return out
}

func isPseudoHeader(name string) bool {
	return len(name) > 0 && name[0] == ':'
}

var _ net.Conn = (*ReorderHTTP2Conn)(nil)
