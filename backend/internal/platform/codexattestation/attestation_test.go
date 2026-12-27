//go:build unit

package codexattestation

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestBuildHeaderMatchesDesktopFixtures(t *testing.T) {
	t.Run("macOS", func(t *testing.T) {
		got, err := BuildHeader(Signals{
			Platform:           "darwin",
			BundleID:           "com.openai.codex",
			SchemaVersion:      1,
			PreferredLanguages: []string{"zh-Hans-CN", "en-US"},
			Locale:             "zh-CN",
			Timezone:           "Asia/Shanghai",
			ScreenSizeSum:      2426,
			ScreenScale:        2,
			AppSessionID:       "11111111-2222-4333-8444-555555555555",
		})
		if err != nil {
			t.Fatalf("BuildHeader() error = %v", err)
		}
		const want = `{"v":1,"s":0,"t":"v1.o2plcnJvcl9jb2RlAWlidW5kbGVfaWRwY29tLm9wZW5haS5jb2RleGFmWFmnAAEBgmp6aC1IYW5zLUNOZWVuLVVTAmV6aC1DTgNtQXNpYS9TaGFuZ2hhaQQZCXoFAgZ4JDExMTExMTExLTIyMjItNDMzMy04NDQ0LTU1NTU1NTU1NTU1NQ"}`
		if got != want {
			t.Fatalf("BuildHeader() = %s, want %s", got, want)
		}
	})

	t.Run("windows with float screen scale", func(t *testing.T) {
		got, err := BuildHeader(Signals{
			Platform:           "win32",
			BundleID:           "com.openai.codex",
			SchemaVersion:      1,
			PreferredLanguages: []string{"zh-CN", "en-US"},
			Locale:             "zh-CN",
			Timezone:           "Asia/Shanghai",
			ScreenSizeSum:      4000,
			ScreenScale:        1.25,
			AppSessionID:       "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
		})
		if err != nil {
			t.Fatalf("BuildHeader() error = %v", err)
		}
		const want = `{"v":1,"s":0,"t":"v1.o2plcnJvcl9jb2RlAWlidW5kbGVfaWRwY29tLm9wZW5haS5jb2RleGFmWFynAAEBgmV6aC1DTmVlbi1VUwJlemgtQ04DbUFzaWEvU2hhbmdoYWkEGQ-gBfs_9AAAAAAAAAZ4JGFhYWFhYWFhLWJiYmItNGNjYy04ZGRkLWVlZWVlZWVlZWVlZQ"}`
		if got != want {
			t.Fatalf("BuildHeader() = %s, want %s", got, want)
		}
	})

	t.Run("linux omits fingerprint", func(t *testing.T) {
		got, err := BuildHeader(Signals{
			Platform: "linux",
			BundleID: "com.openai.codex",
		})
		if err != nil {
			t.Fatalf("BuildHeader() error = %v", err)
		}
		const want = `{"v":1,"s":0,"t":"v1.omplcnJvcl9jb2RlAWlidW5kbGVfaWRwY29tLm9wZW5haS5jb2RleA"}`
		if got != want {
			t.Fatalf("BuildHeader() = %s, want %s", got, want)
		}
	})
}

func TestBuildHeaderEnvelopeAndDefaults(t *testing.T) {
	got, err := BuildHeader(Signals{
		Platform:           "macos",
		SchemaVersion:      1,
		PreferredLanguages: make([]string, 0),
		Locale:             strings.Repeat("x", 80),
		Timezone:           "",
		ScreenSizeSum:      0,
		ScreenScale:        2,
		AppSessionID:       "session-1",
	})
	if err != nil {
		t.Fatalf("BuildHeader() error = %v", err)
	}
	var envelope struct {
		V int    `json:"v"`
		S int    `json:"s"`
		T string `json:"t"`
	}
	if err := json.Unmarshal([]byte(got), &envelope); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if envelope.V != 1 || envelope.S != 0 || !strings.HasPrefix(envelope.T, "v1.") {
		t.Fatalf("unexpected envelope: %+v", envelope)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(envelope.T, "v1."))
	if err != nil {
		t.Fatalf("decode token payload: %v", err)
	}
	raw := string(payload)
	for _, want := range []string{
		"error_code",
		"bundle_id",
		DefaultBundleID,
		"f",
		strings.Repeat("x", 64),
		"unknown",
		"session-1",
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("payload missing %q: %q", want, raw)
		}
	}
	if strings.Contains(raw, strings.Repeat("x", 65)) {
		t.Fatalf("locale was not truncated to 64 bytes")
	}
}

func TestBuildHeaderRejectsInvalidSignals(t *testing.T) {
	cases := []Signals{
		{Platform: "darwin", ScreenSizeSum: -1, ScreenScale: 2, AppSessionID: "s"},
		{Platform: "darwin", ScreenSizeSum: 1, ScreenScale: 2},
		{Platform: "win32", ScreenSizeSum: 1, ScreenScale: -1, AppSessionID: "s"},
		{Platform: "win32", ScreenSizeSum: 1, ScreenScale: 2, SchemaVersion: -1, AppSessionID: "s"},
	}
	for i, tc := range cases {
		if _, err := BuildHeader(tc); err == nil {
			t.Fatalf("case %d: expected error", i)
		}
	}
}
