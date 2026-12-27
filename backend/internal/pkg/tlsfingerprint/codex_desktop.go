package tlsfingerprint

import utls "github.com/refraction-networking/utls"

// S2A-CODEX-011: Rustls ClientHello emitted by Codex Desktop (captured
// 2026-12-27 with the local fake upstream). Desktop uses rustls with aws-lc-rs:
//   - TLS 1.3 suites first, then ECDHE AEAD suites, no CBC / RSA kex;
//   - X25519MLKEM768 hybrid key share followed by X25519;
//   - ext set: supported_versions(43), supported_groups(10),
//     signature_algorithms(13), psk_key_exchange_modes(45),
//     extended_master_secret(23), ec_point_formats(11), status_request(5),
//     session_ticket(35), key_share(51), plus alpn(16) on HTTP/2 and SNI(0)
//     for DNS names. Extensions are shuffled by rustls per connection.
var (
	codexDesktopCipherSuites = []uint16{
		0x1302, // TLS_AES_256_GCM_SHA384
		0x1301, // TLS_AES_128_GCM_SHA256
		0x1303, // TLS_CHACHA20_POLY1305_SHA256
		0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
		0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
		0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
		0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
		0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
		0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
		0x00ff, // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
	}
	codexDesktopCurves = []uint16{
		0x11ec, // X25519MLKEM768
		0x001d, // X25519
		0x0017, // secp256r1
		0x0018, // secp384r1
	}
	codexDesktopSignatureAlgorithms = []uint16{
		0x0503, // ecdsa_secp384r1_sha384
		0x0403, // ecdsa_secp256r1_sha256
		0x0603, // ecdsa_secp521r1_sha512
		0x0807, // ed25519
		0x0806, // rsa_pss_rsae_sha512
		0x0805, // rsa_pss_rsae_sha384
		0x0804, // rsa_pss_rsae_sha256
		0x0601, // rsa_pkcs1_sha512
		0x0501, // rsa_pkcs1_sha384
		0x0401, // rsa_pkcs1_sha256
		0x0904, // rustls/aws-lc-rs private-use sig scheme 1
		0x0905, // rustls/aws-lc-rs private-use sig scheme 2
		0x0906, // rustls/aws-lc-rs private-use sig scheme 3
	}
	// Extension 0 (server_name) is part of the Rustls set for DNS targets and is
	// removed by performTLSHandshake (SNIOnlyForDomain) for IP-literal targets.
	codexDesktopHTTPExtensions = []uint16{43, 10, 16, 35, 13, 45, 23, 11, 5, 51, 0}
	codexDesktopWSExtensions   = []uint16{43, 10, 35, 13, 45, 23, 11, 5, 51, 0}
)

// CodexDesktopHTTPProfile returns the rustls fingerprint used by Codex Desktop
// for HTTPS HTTP/2 /v1/responses upstream calls.
func CodexDesktopHTTPProfile() *Profile {
	return &Profile{
		Name:                "codex-desktop-rustls-http",
		CipherSuites:        append([]uint16(nil), codexDesktopCipherSuites...),
		Curves:              append([]uint16(nil), codexDesktopCurves...),
		PointFormats:        []uint16{0},
		SignatureAlgorithms: append([]uint16(nil), codexDesktopSignatureAlgorithms...),
		ALPNProtocols:       []string{"h2", "http/1.1"},
		SupportedVersions:   []uint16{utls.VersionTLS13, utls.VersionTLS12},
		KeyShareGroups:      []uint16{0x11ec, 0x001d},
		PSKModes:            []uint16{1},
		Extensions:          append([]uint16(nil), codexDesktopHTTPExtensions...),
		ShuffleExtensions:   true,
		SNIOnlyForDomain:    true,
		TLSVersMin:          utls.VersionTLS12,
		TLSVersMax:          utls.VersionTLS13,
	}
}

// CodexDesktopWSProfile returns the rustls fingerprint used by Codex Desktop
// for the WebSocket upgrade: identical to HTTP except that it offers no ALPN.
func CodexDesktopWSProfile() *Profile {
	return &Profile{
		Name:                "codex-desktop-rustls-ws",
		CipherSuites:        append([]uint16(nil), codexDesktopCipherSuites...),
		Curves:              append([]uint16(nil), codexDesktopCurves...),
		PointFormats:        []uint16{0},
		SignatureAlgorithms: append([]uint16(nil), codexDesktopSignatureAlgorithms...),
		SupportedVersions:   []uint16{utls.VersionTLS13, utls.VersionTLS12},
		KeyShareGroups:      []uint16{0x11ec, 0x001d},
		PSKModes:            []uint16{1},
		Extensions:          append([]uint16(nil), codexDesktopWSExtensions...),
		ShuffleExtensions:   true,
		SNIOnlyForDomain:    true,
		TLSVersMin:          utls.VersionTLS12,
		TLSVersMax:          utls.VersionTLS13,
	}
}
