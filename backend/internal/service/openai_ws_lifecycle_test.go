package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"
)

func TestWSLifetimeLimit(t *testing.T) {
	require.True(t, isWSLifetimeLimit([]byte(`{"error":{"code":"websocket_connection_limit_reached"}}`)))
	require.True(t, isWSLifetimeLimit([]byte(`{"response":{"error":{"code":"websocket_connection_limit_reached"}}}`)))
	require.False(t, isWSLifetimeLimit([]byte(`{"error":{"message":"websocket_connection_limit_reached","code":"rate_limit_exceeded"}}`)))
	now := time.Now()
	l := wsLifecycle{mode: "ctx_pool", started: now.Add(-31 * time.Minute), turn: 4, strict: true, due: true, result: "skipped"}
	enc := zapcore.NewMapObjectEncoder()
	for _, field := range l.fields(1, now, time.Hour, 0) {
		field.AddTo(enc)
	}
	require.Equal(t, int64(3600000), enc.Fields["connection_age_ms"])
	require.Equal(t, int64(1860000), enc.Fields["downstream_age_ms"])
	require.Equal(t, "strict_affinity", enc.Fields["rotation_skipped_reason"])
	require.NotContains(t, enc.Fields, "upstream_close_code")
	require.Len(t, enc.Fields, 9)
}
