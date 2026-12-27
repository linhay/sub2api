package service

import (
	"bytes"
	"net/http"

	"github.com/Wei-Shaw/sub2api/internal/pkg/codexwire"
)

// applyCodexHTTPWireFidelity applies S2A-CODEX-011 wire-level serialization
// alignment to a settled Codex OAuth HTTP request:
//   - x-codex-turn-metadata header JSON in Codex Desktop serde key order;
//   - request body top-level / client_metadata / embedded turn metadata order;
//   - mark the context so the repository selects the rustls + ordered HTTP/2
//     transport instead of Go's default transport.
//
// It runs after S2A-CODEX-009/010 transformations and before compression.
func applyCodexHTTPWireFidelity(req *http.Request) error {
	if req == nil {
		return nil
	}
	codexwire.ReorderTurnMetadataHeader(req.Header)
	current, err := snapshotCodexHTTPRequestBody(req)
	if err != nil {
		return err
	}
	if len(current) > 0 {
		reordered := codexwire.ReorderCodexRequestJSON(current)
		if !bytes.Equal(reordered, current) {
			replaceHTTPRequestBody(req, reordered)
		}
	}
	*req = *req.WithContext(codexwire.WithHTTPFidelity(req.Context()))
	return nil
}
