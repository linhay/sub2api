package service

import (
	"context"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/tidwall/gjson"
	"go.uber.org/zap"
)

// Only record decisions and the upstream lifetime error. Never retain frame
// contents, response IDs, raw close reasons or session identifiers.
type wsLifecycle struct {
	mode        string
	started     time.Time
	turn        int
	strict, due bool
	result      string
}

func (l wsLifecycle) fields(accountID int64, now time.Time, age time.Duration, code int) []zap.Field {
	skip := ""
	if l.result == "skipped" {
		skip = "strict_affinity"
	}
	fields := []zap.Field{
		zap.Int64("account_id", accountID), zap.String("ingress_mode", l.mode),
		zap.Int64("connection_age_ms", age.Milliseconds()), zap.Int64("downstream_age_ms", now.Sub(l.started).Milliseconds()),
		zap.Int("turn_count", l.turn), zap.Bool("strict_affinity", l.strict), zap.Bool("rotation_due", l.due),
		zap.String("rotation_skipped_reason", skip), zap.String("rotation_result", l.result),
	}
	if code > 0 {
		fields = append(fields, zap.Int("upstream_close_code", code))
	}
	return fields
}

func (l wsLifecycle) observeLimit(ctx context.Context, accountID int64, now time.Time, age time.Duration, frame []byte) {
	if !isWSLifetimeLimit(frame) {
		return
	}
	// An application error frame need not be followed by a WebSocket close.
	logger.FromContext(ctx).Warn("openai.ws.connection_limit", l.fields(accountID, now, age, 0)...)
}
func isWSLifetimeLimit(frame []byte) bool {
	return gjson.GetBytes(frame, "error.code").String() == "websocket_connection_limit_reached" || gjson.GetBytes(frame, "response.error.code").String() == "websocket_connection_limit_reached"
}
