package tlsfingerprint

import (
	"reflect"
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestCodexDesktopHTTPProfile(t *testing.T) {
	p := CodexDesktopHTTPProfile()
	if p == nil {
		t.Fatal("nil profile")
	}
	if !p.ShuffleExtensions || !p.SNIOnlyForDomain {
		t.Fatalf("expected shuffled extensions and SNI only for domains")
	}
	if p.TLSVersMin != utls.VersionTLS12 || p.TLSVersMax != utls.VersionTLS13 {
		t.Fatalf("TLS versions = %x..%x, want 0303..0304", p.TLSVersMin, p.TLSVersMax)
	}
	if !reflect.DeepEqual(p.ALPNProtocols, []string{"h2", "http/1.1"}) {
		t.Fatalf("ALPN = %v, want [h2 http/1.1]", p.ALPNProtocols)
	}
	if !reflect.DeepEqual(p.Extensions, []uint16{43, 10, 16, 35, 13, 45, 23, 11, 5, 51, 0}) {
		t.Fatalf("HTTP extensions = %v", p.Extensions)
	}
	if !reflect.DeepEqual(p.KeyShareGroups, []uint16{0x11ec, 0x001d}) {
		t.Fatalf("key shares = %x", p.KeyShareGroups)
	}
	if !reflect.DeepEqual(p.SignatureAlgorithms, []uint16{
		0x0503, 0x0403, 0x0603, 0x0807, 0x0806, 0x0805, 0x0804,
		0x0601, 0x0501, 0x0401, 0x0904, 0x0905, 0x0906,
	}) {
		t.Fatalf("sigalgs = %x", p.SignatureAlgorithms)
	}
}

func TestCodexDesktopWSProfileHasNoALPN(t *testing.T) {
	p := CodexDesktopWSProfile()
	if len(p.ALPNProtocols) != 0 {
		t.Fatalf("WS profile ALPN = %v, want none", p.ALPNProtocols)
	}
	if !reflect.DeepEqual(p.Extensions, []uint16{43, 10, 35, 13, 45, 23, 11, 5, 51, 0}) {
		t.Fatalf("WS extensions = %v", p.Extensions)
	}
	spec := buildClientHelloSpecFromProfile(p)
	for _, ext := range spec.Extensions {
		if _, ok := ext.(*utls.ALPNExtension); ok {
			t.Fatalf("WS ClientHello must not contain ALPN extension")
		}
	}
	if len(spec.CipherSuites) != 10 {
		t.Fatalf("cipher suites len = %d, want 10", len(spec.CipherSuites))
	}
	if len(spec.Extensions) != 10 {
		t.Fatalf("WS extensions len = %d, want 10 (incl. SNI)", len(spec.Extensions))
	}
	foundSNI := false
	for _, ext := range spec.Extensions {
		if _, ok := ext.(*utls.SNIExtension); ok {
			foundSNI = true
		}
	}
	if !foundSNI {
		t.Fatalf("WS profile must include SNI extension for DNS targets")
	}
}

func TestCodexDesktopProfilesShuffleExtensionOrder(t *testing.T) {
	p := CodexDesktopHTTPProfile()
	base := append([]uint16(nil), p.Extensions...)
	wantSet := make(map[uint16]int, len(base))
	for _, id := range base {
		wantSet[id]++
	}
	seenDifferent := false
	for i := 0; i < 30; i++ {
		got := buildClientHelloSpecFromProfile(p)
		if len(got.Extensions) != len(base) {
			t.Fatalf("iteration %d: extension count = %d, want %d", i, len(got.Extensions), len(base))
		}
		gotSet := make(map[uint16]int, len(got.Extensions))
		for _, ext := range got.Extensions {
			gotSet[extensionID(ext)]++
		}
		if !reflect.DeepEqual(gotSet, wantSet) {
			t.Fatalf("iteration %d: extension set changed: %v vs %v", i, gotSet, wantSet)
		}
	}
	for i := 0; i < 20; i++ {
		if !reflect.DeepEqual(shuffledExtensionOrder(base), base) {
			seenDifferent = true
			break
		}
	}
	if !seenDifferent {
		t.Fatalf("shuffledExtensionOrder never produced a different order")
	}
	// Input slice must never be mutated by shuffling.
	orig := append([]uint16(nil), base...)
	_ = shuffledExtensionOrder(base)
	if !reflect.DeepEqual(base, orig) {
		t.Fatalf("shuffledExtensionOrder mutated its input")
	}
}

func extensionID(ext utls.TLSExtension) uint16 {
	switch ext.(type) {
	case *utls.SNIExtension:
		return 0
	case *utls.StatusRequestExtension:
		return 5
	case *utls.SupportedCurvesExtension:
		return 10
	case *utls.SupportedPointsExtension:
		return 11
	case *utls.SignatureAlgorithmsExtension:
		return 13
	case *utls.ALPNExtension:
		return 16
	case *utls.ExtendedMasterSecretExtension:
		return 23
	case *utls.SessionTicketExtension:
		return 35
	case *utls.SupportedVersionsExtension:
		return 43
	case *utls.PSKKeyExchangeModesExtension:
		return 45
	case *utls.KeyShareExtension:
		return 51
	case *utls.GenericExtension:
		return ext.(*utls.GenericExtension).Id
	default:
		return 0xffff
	}
}
