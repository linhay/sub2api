// Package codexattestation builds the x-oai-attestation header emitted by
// OpenAI's ChatGPT Desktop app-server host (v26.1218.51550).
//
// The current Desktop app no longer loads the macOS DeviceCheck native module:
// its Electron main process encodes a small CBOR fingerprint map in pure JS
// and app-server wraps the result in a compact {"v":1,"s":0,"t":"v1...."}
// JSON envelope. This package mirrors that wire format so Codex OAuth
// requests produced by Sub2API carry the same client attestation header shape
// as the real Desktop app on macOS and Windows.
package codexattestation

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultBundleID is the production ChatGPT Desktop bundle identifier
	// (com.openai.codex).
	DefaultBundleID = "com.openai.codex"

	maxPreferredLanguages = 16
	maxSignalStringLen    = 64
	maxAppSessionIDLen    = 128
)

// Signals captures the fields the Desktop app includes in the CBOR "f"
// fingerprint when running on macOS or Windows.
type Signals struct {
	Platform           string
	BundleID           string
	SchemaVersion      int
	PreferredLanguages []string
	Locale             string
	Timezone           string
	ScreenSizeSum      int
	ScreenScale        float64
	AppSessionID       string
}

type attestationEnvelope struct {
	V uint8  `json:"v"`
	S uint8  `json:"s"`
	T string `json:"t"`
}

// BuildHeader returns the exact x-oai-attestation header value produced by
// app-server for an OK attestation/generate response from Desktop.
func BuildHeader(signals Signals) (string, error) {
	bundleID := strings.TrimSpace(signals.BundleID)
	if bundleID == "" {
		bundleID = DefaultBundleID
	}
	if !utf8.ValidString(bundleID) {
		return "", errors.New("codex attestation bundle id is not valid UTF-8")
	}

	entries := []cborPair{
		{key: encodeText("error_code"), value: encodeUint(1)},
		{key: encodeText("bundle_id"), value: encodeText(bundleID)},
	}
	if supportsFingerprint(signals.Platform) {
		fingerprint, err := encodeFingerprint(signals)
		if err != nil {
			return "", err
		}
		entries = append(entries, cborPair{
			key:   encodeText("f"),
			value: encodeByteString(fingerprint),
		})
	}
	payload := encodeMap(entries)
	token := "v1." + base64.RawURLEncoding.EncodeToString(payload)
	body, err := json.Marshal(attestationEnvelope{V: 1, S: 0, T: token})
	if err != nil {
		return "", fmt.Errorf("marshal codex attestation envelope: %w", err)
	}
	return string(body), nil
}

func supportsFingerprint(platform string) bool {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "darwin", "macos", "mac", "win32", "windows":
		return true
	default:
		return false
	}
}

func encodeFingerprint(signals Signals) ([]byte, error) {
	if signals.SchemaVersion < 0 || uint64(signals.SchemaVersion) > math.MaxUint32 {
		return nil, errors.New("codex attestation schema version must fit a CBOR uint32")
	}
	if signals.ScreenSizeSum < 0 || uint64(signals.ScreenSizeSum) > math.MaxUint32 {
		return nil, errors.New("codex attestation screen size sum must fit a CBOR uint32")
	}
	if math.IsNaN(signals.ScreenScale) || math.IsInf(signals.ScreenScale, 0) || signals.ScreenScale < 0 {
		return nil, errors.New("codex attestation screen scale must be finite and non-negative")
	}
	appSessionID := truncateUTF8(strings.TrimSpace(signals.AppSessionID), maxAppSessionIDLen)
	if appSessionID == "" {
		return nil, errors.New("codex attestation app session id is required")
	}

	locale := truncateUTF8(signals.Locale, maxSignalStringLen)
	if locale == "" {
		locale = "unknown"
	}
	timezone := truncateUTF8(signals.Timezone, maxSignalStringLen)
	if timezone == "" {
		timezone = "unknown"
	}
	languages := signals.PreferredLanguages
	if len(languages) == 0 {
		languages = []string{locale}
	}
	if len(languages) > maxPreferredLanguages {
		languages = languages[:maxPreferredLanguages]
	}
	encodedLanguages := make([]byte, 0, len(languages)*16)
	encodedLanguages = append(encodedLanguages, encodeTypeAndLength(0x80, uint64(len(languages)))...)
	for _, language := range languages {
		encodedLanguages = append(encodedLanguages, encodeText(truncateUTF8(language, maxSignalStringLen))...)
	}

	entries := []cborPair{
		{key: encodeUint(0), value: encodeUint(uint64(signals.SchemaVersion))},
		{key: encodeUint(1), value: encodedLanguages},
		{key: encodeUint(2), value: encodeText(locale)},
		{key: encodeUint(3), value: encodeText(timezone)},
		{key: encodeUint(4), value: encodeUint(uint64(signals.ScreenSizeSum))},
		{key: encodeUint(5), value: encodeScreenScale(signals.ScreenScale)},
		{key: encodeUint(6), value: encodeText(appSessionID)},
	}
	return encodeMap(entries), nil
}

func encodeScreenScale(scale float64) []byte {
	if scale >= 0 && scale <= 1<<53 && math.Trunc(scale) == scale {
		return encodeUint(uint64(scale))
	}
	buf := make([]byte, 9)
	buf[0] = 0xfb
	binary.BigEndian.PutUint64(buf[1:], math.Float64bits(scale))
	return buf
}

type cborPair struct {
	key   []byte
	value []byte
}

func encodeMap(entries []cborPair) []byte {
	size := 0
	for i := range entries {
		size += len(entries[i].key) + len(entries[i].value)
	}
	out := make([]byte, 0, len(encodeTypeAndLength(0xa0, uint64(len(entries))))+size)
	out = append(out, encodeTypeAndLength(0xa0, uint64(len(entries)))...)
	for i := range entries {
		out = append(out, entries[i].key...)
		out = append(out, entries[i].value...)
	}
	return out
}

func encodeText(value string) []byte {
	raw := []byte(value)
	out := make([]byte, 0, len(encodeTypeAndLength(0x60, uint64(len(raw))))+len(raw))
	out = append(out, encodeTypeAndLength(0x60, uint64(len(raw)))...)
	return append(out, raw...)
}

func encodeByteString(raw []byte) []byte {
	out := make([]byte, 0, len(encodeTypeAndLength(0x40, uint64(len(raw))))+len(raw))
	out = append(out, encodeTypeAndLength(0x40, uint64(len(raw)))...)
	return append(out, raw...)
}

func encodeUint(value uint64) []byte {
	return encodeTypeAndLength(0x00, value)
}

// encodeTypeAndLength mirrors Desktop's Ts(e,t): it supports 0..uint32
// lengths/values and fails for anything larger instead of emitting an
// alternate encoding the app never generates.
func encodeTypeAndLength(base byte, value uint64) []byte {
	switch {
	case value < 24:
		return []byte{base + byte(value)}
	case value <= 0xff:
		return []byte{base + 24, byte(value)}
	case value <= 0xffff:
		buf := make([]byte, 3)
		buf[0] = base + 25
		binary.BigEndian.PutUint16(buf[1:], uint16(value))
		return buf
	case value <= 0xffffffff:
		buf := make([]byte, 5)
		buf[0] = base + 26
		binary.BigEndian.PutUint32(buf[1:], uint32(value))
		return buf
	default:
		panic(fmt.Sprintf("codex attestation CBOR value too large: %d", value))
	}
}

func truncateUTF8(value string, limit int) string {
	value = strings.TrimSpace(value)
	if limit <= 0 || len(value) <= limit {
		return value
	}
	// Match JS String.prototype.slice(0, limit) for the ASCII values used by
	// Desktop signals without producing invalid UTF-8 on multi-byte input.
	value = value[:limit]
	for len(value) > 0 && !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}
