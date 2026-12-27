package tlsfingerprint

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func readClientHelloExtensionIDs(t *testing.T, conn net.Conn) ([]uint16, []byte) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		t.Fatalf("read TLS record header: %v", err)
	}
	recordLen := int(binary.BigEndian.Uint16(header[3:5]))
	record := make([]byte, recordLen)
	if _, err := io.ReadFull(conn, record); err != nil {
		t.Fatalf("read TLS record body: %v", err)
	}
	if header[0] != 0x16 || record[0] != 0x01 {
		t.Fatalf("not a TLS ClientHello: record=%x handshake=%x", header[0], record[0])
	}
	p := record[4:] // handshake header
	p = p[2:]       // legacy_version
	p = p[32:]      // random
	sidLen := int(p[0])
	p = p[1+sidLen:]
	csLen := int(binary.BigEndian.Uint16(p[:2]))
	p = p[2+csLen:]
	compLen := int(p[0])
	p = p[1+compLen:]
	extTotal := int(binary.BigEndian.Uint16(p[:2]))
	p = p[2 : 2+extTotal]
	var ids []uint16
	var sniRaw []byte
	for len(p) >= 4 {
		id := binary.BigEndian.Uint16(p[:2])
		l := int(binary.BigEndian.Uint16(p[2:4]))
		data := p[4 : 4+l]
		p = p[4+l:]
		ids = append(ids, id)
		if id == 0 {
			sniRaw = append([]byte(nil), data...)
		}
	}
	return ids, sniRaw
}

func captureCodexHello(t *testing.T, profile *Profile, dialAddr string) ([]uint16, []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	type result struct {
		ids []uint16
		sni []byte
	}
	done := make(chan result, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		ids, sni := readClientHelloExtensionIDs(t, conn)
		done <- result{ids: ids, sni: sni}
	}()
	baseDialer := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, dialErr := NewDialer(profile, baseDialer).DialTLSContext(ctx, "tcp", dialAddr)
	if dialErr == nil {
		t.Fatalf("expected handshake error after ClientHello capture")
	}
	var errStr string
	if errors.Is(dialErr, context.DeadlineExceeded) {
		errStr = dialErr.Error()
	}
	_ = errStr
	select {
	case got := <-done:
		return got.ids, got.sni
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for captured ClientHello")
		return nil, nil
	}
}

func TestCodexDesktopProfilesSendSNIOnlyForDomains(t *testing.T) {
	for _, tc := range []struct {
		name       string
		profile    *Profile
		ipWantExts []uint16
	}{
		{"http", CodexDesktopHTTPProfile(), []uint16{5, 10, 11, 13, 16, 23, 35, 43, 45, 51}},
		{"ws", CodexDesktopWSProfile(), []uint16{5, 10, 11, 13, 23, 35, 43, 45, 51}},
	} {
		t.Run(tc.name+"-ip", func(t *testing.T) {
			ids, sni := captureCodexHello(t, tc.profile, "127.0.0.1:443")
			for _, id := range ids {
				if id == 0 || len(sni) != 0 {
					t.Fatalf("IP target must not send SNI, exts=%v sni=%x", ids, sni)
				}
			}
			if len(ids) != len(tc.ipWantExts) {
				t.Fatalf("IP ext count=%d want %d: %v", len(ids), len(tc.ipWantExts), ids)
			}
			seen := make(map[uint16]bool)
			for _, id := range ids {
				seen[id] = true
			}
			for _, want := range tc.ipWantExts {
				if !seen[want] {
					t.Fatalf("missing ext %d in IP hello: %v", want, ids)
				}
			}
		})
		t.Run(tc.name+"-domain", func(t *testing.T) {
			ids, sni := captureCodexHello(t, tc.profile, "chatgpt.com:443")
			found := false
			for _, id := range ids {
				if id == 0 {
					found = true
				}
			}
			if !found || len(sni) == 0 {
				t.Fatalf("domain target must send SNI, exts=%v sni=%x", ids, sni)
			}
			// SNI extension data: list length(2), name type(1=host_name), name length(2), name.
			if len(sni) < 5 || sni[2] != 0 {
				t.Fatalf("unexpected SNI payload: %x", sni)
			}
			nameLen := int(binary.BigEndian.Uint16(sni[3:5]))
			if string(sni[5:5+nameLen]) != "chatgpt.com" {
				t.Fatalf("SNI host = %q, want chatgpt.com", sni[5:5+nameLen])
			}
		})
	}
}
