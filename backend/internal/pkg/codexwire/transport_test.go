package codexwire

import (
	"errors"
	"net/url"
	"testing"
)

func TestSupportsFingerprintProxy(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{"", true},
		{"http://proxy.example:8080", true},
		{"socks5://127.0.0.1:1080", true},
		{"socks5h://127.0.0.1:1080", true},
		{"https://proxy.example:443", false},
	}
	for _, tc := range cases {
		var u *url.URL
		if tc.raw != "" {
			parsed, err := url.Parse(tc.raw)
			if err != nil {
				t.Fatal(err)
			}
			u = parsed
		}
		if got := SupportsFingerprintProxy(u); got != tc.want {
			t.Errorf("SupportsFingerprintProxy(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestTransportsRejectHTTPSProxyWithSentinel(t *testing.T) {
	proxy, err := url.Parse("https://proxy.example:443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewHTTP2Transport(HTTP2TransportOptions{ProxyURL: proxy}); !errors.Is(err, ErrUnsupportedProxy) {
		t.Fatalf("NewHTTP2Transport HTTPS proxy err = %v, want ErrUnsupportedProxy", err)
	}
	if _, err := NewWSTransport(proxy, 0); !errors.Is(err, ErrUnsupportedProxy) {
		t.Fatalf("NewWSTransport HTTPS proxy err = %v, want ErrUnsupportedProxy", err)
	}
}

func TestNewHTTP2TransportAndWSTransportConstruct(t *testing.T) {
	if _, err := NewHTTP2Transport(HTTP2TransportOptions{}); err != nil {
		t.Fatalf("NewHTTP2Transport: %v", err)
	}
	if _, err := NewWSTransport(nil, 0); err != nil {
		t.Fatalf("NewWSTransport: %v", err)
	}
}
