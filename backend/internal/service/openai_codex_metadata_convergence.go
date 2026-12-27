package service

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/Wei-Shaw/sub2api/internal/pkg/codexwire"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// S2A-CODEX-010: keep Codex client-provided metadata consistent with the final
// outbound identity after identity enforcement / gateway rewrites:
//  1. top-level client_metadata.originator, when already present, must match the
//     final outbound originator header (S2A-CODEX-009 only backfills
//     server-synthesized metadata);
//  2. the platform-bound sandbox tag inside x-codex-turn-metadata (both the
//     compatibility header and the body-embedded JSON) must match the OS claimed
//     by the final outbound User-Agent; e.g. a macOS desktop client ("seatbelt")
//     forced to the canonical Linux CLI identity becomes "seccomp".
//
// Neutral values ("none", "external") and unknown values/UAs are left untouched.
// Requests whose outbound identity already matches their metadata stay
// byte-for-byte unchanged, and the rollback switch restores the previous behavior.

const (
	codexSandboxTagSeatbelt       = "seatbelt"
	codexSandboxTagSeccomp        = "seccomp"
	codexSandboxTagWindowsSandbox = "windows_sandbox"
	codexSandboxTagWindowsMXC     = "windows_mxc"
)

// codexIdentityMetadataConvergenceEnabled is published from
// gateway.disable_codex_identity_metadata_convergence at service construction.
// Zero value is enabled (opt-out switch), mirroring the other S2A rollback flags.
var codexIdentityMetadataConvergenceEnabled = func() *atomic.Bool {
	v := &atomic.Bool{}
	v.Store(true)
	return v
}()

// SetCodexIdentityMetadataConvergenceEnabled publishes the rollback switch for
// S2A-CODEX-010 metadata identity convergence.
func SetCodexIdentityMetadataConvergenceEnabled(enabled bool) {
	codexIdentityMetadataConvergenceEnabled.Store(enabled)
}

// codexIdentityMetadataConvergenceActive reports whether S2A-CODEX-010 is active.
func codexIdentityMetadataConvergenceActive() bool {
	return codexIdentityMetadataConvergenceEnabled.Load()
}

// codexSandboxPlatformOwner returns the OS bucket that owns a platform-bound
// sandbox tag, or "" for platform-neutral / unknown values.
func codexSandboxPlatformOwner(tag string) string {
	switch tag {
	case codexSandboxTagSeatbelt:
		return codexOSBucketMac
	case codexSandboxTagSeccomp:
		return codexOSBucketLinux
	case codexSandboxTagWindowsSandbox, codexSandboxTagWindowsMXC:
		return codexOSBucketWindows
	default:
		return ""
	}
}

func codexCanonicalSandboxTagForOS(osBucket string) string {
	switch osBucket {
	case codexOSBucketMac:
		return codexSandboxTagSeatbelt
	case codexOSBucketLinux:
		return codexSandboxTagSeccomp
	case codexOSBucketWindows:
		return codexSandboxTagWindowsSandbox
	default:
		return ""
	}
}

// convergeCodexTurnMetadataSandbox rewrites a platform-bound sandbox tag that
// belongs to a different OS than the final outbound User-Agent. Only the
// sandbox field is touched; all other fields and key rendering are preserved.
func convergeCodexTurnMetadataSandbox(rawTurn string, outboundOSBucket string) (string, bool) {
	if strings.TrimSpace(rawTurn) == "" || outboundOSBucket == "" || !gjson.Valid(rawTurn) {
		return rawTurn, false
	}
	var metadata map[string]any
	if err := json.Unmarshal([]byte(rawTurn), &metadata); err != nil || metadata == nil {
		return rawTurn, false
	}
	current, ok := metadata["sandbox"].(string)
	if !ok {
		return rawTurn, false
	}
	owner := codexSandboxPlatformOwner(current)
	if owner == "" || owner == outboundOSBucket {
		return rawTurn, false
	}
	target := codexCanonicalSandboxTagForOS(outboundOSBucket)
	if target == "" || target == current {
		return rawTurn, false
	}
	metadata["sandbox"] = target
	encoded, err := marshalCodexTurnMetadata(metadata)
	if err != nil {
		return rawTurn, false
	}
	// S2A-CODEX-011: keep rewritten metadata in Codex Desktop serde key order.
	return string(codexwire.ReorderTurnMetadataJSON(encoded)), true
}

// convergeCodexOutboundIdentityMetadata converges client-provided metadata in a
// raw JSON request/frame body to the settled outbound identity. It never adds a
// missing client_metadata.originator, and leaves non-object bodies untouched.
func convergeCodexOutboundIdentityMetadata(rawBody []byte, originator, userAgent string) ([]byte, bool, error) {
	if len(rawBody) == 0 || !codexIdentityMetadataConvergenceActive() {
		return rawBody, false, nil
	}
	originator = strings.TrimSpace(originator)
	osBucket, hasOS := classifyKnownCodexUAOSBucket(userAgent)
	if originator == "" && !hasOS {
		return rawBody, false, nil
	}
	if !gjson.GetBytes(rawBody, "client_metadata").IsObject() {
		return rawBody, false, nil
	}
	updated := rawBody
	changed := false
	if originator != "" {
		existing := gjson.GetBytes(updated, "client_metadata.originator")
		if existing.Exists() && existing.Type == gjson.String {
			current := strings.TrimSpace(existing.String())
			if current != "" && current != originator {
				next, err := sjson.SetBytes(updated, "client_metadata.originator", originator)
				if err != nil {
					return rawBody, false, err
				}
				updated = next
				changed = true
			}
		}
	}
	if hasOS {
		embedded := gjson.GetBytes(updated, "client_metadata."+openAIWSTurnMetadataHeader)
		if embedded.Exists() && embedded.Type == gjson.String {
			if convergedTurn, tmChanged := convergeCodexTurnMetadataSandbox(embedded.String(), osBucket); tmChanged {
				next, err := sjson.SetBytes(updated, "client_metadata."+openAIWSTurnMetadataHeader, convergedTurn)
				if err != nil {
					return rawBody, false, err
				}
				updated = next
				changed = true
			}
		}
	}
	if !changed {
		return rawBody, false, nil
	}
	return updated, true, nil
}

// convergeCodexTurnMetadataHeaderSandbox converges the bounded compatibility
// header x-codex-turn-metadata using the final outbound User-Agent.
func convergeCodexTurnMetadataHeaderSandbox(headers http.Header) {
	if headers == nil || !codexIdentityMetadataConvergenceActive() {
		return
	}
	rawTurn := strings.TrimSpace(headers.Get(openAIWSTurnMetadataHeader))
	if rawTurn == "" {
		return
	}
	osBucket, ok := classifyKnownCodexUAOSBucket(headers.Get("user-agent"))
	if !ok {
		return
	}
	if converged, changed := convergeCodexTurnMetadataSandbox(rawTurn, osBucket); changed {
		headers.Set(openAIWSTurnMetadataHeader, converged)
	}
}

// convergeCodexIdentityMetadataIntoHTTPRequest converges header and body
// carriers of a settled Codex OAuth HTTP request and keeps req.Body /
// ContentLength / GetBody consistent. Safe to call repeatedly.
func convergeCodexIdentityMetadataIntoHTTPRequest(req *http.Request) error {
	if req == nil || !codexIdentityMetadataConvergenceActive() {
		return nil
	}
	convergeCodexTurnMetadataHeaderSandbox(req.Header)
	originator := strings.TrimSpace(req.Header.Get("originator"))
	_, hasOS := classifyKnownCodexUAOSBucket(req.Header.Get("user-agent"))
	if originator == "" && !hasOS {
		return nil
	}
	current, err := snapshotCodexHTTPRequestBody(req)
	if err != nil || len(current) == 0 {
		return err
	}
	updated, changed, convErr := convergeCodexOutboundIdentityMetadata(current, originator, req.Header.Get("user-agent"))
	if convErr != nil || !changed {
		return convErr
	}
	replaceHTTPRequestBody(req, updated)
	return nil
}

func snapshotCodexHTTPRequestBody(req *http.Request) ([]byte, error) {
	if req == nil {
		return nil, nil
	}
	if req.GetBody != nil {
		bodyReader, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		body, readErr := io.ReadAll(bodyReader)
		_ = bodyReader.Close()
		return body, readErr
	}
	if req.Body == nil {
		return nil, nil
	}
	body, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err == nil {
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	return body, err
}
