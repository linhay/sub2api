//go:build unit

package repository

import (
	"database/sql"
	"encoding/json"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
)

func TestOpsInsertErrorLogArgsPreservesExplicitZeroUpstreamStatus(t *testing.T) {
	zero := 0
	args := opsInsertErrorLogArgs(&service.OpsInsertErrorLogInput{UpstreamStatusCode: &zero})

	require.Len(t, args, 41)
	encoded, ok := args[27].(sql.NullInt64)
	require.True(t, ok)
	require.True(t, encoded.Valid)
	require.Zero(t, encoded.Int64)
}

func TestOpsErrorLogUserAgentStages(t *testing.T) {
	entry := service.OpsInsertErrorLogInput{UserAgent: "legacy"}
	args := opsInsertErrorLogArgs(&entry)
	require.Equal(t, sql.NullString{String: "legacy", Valid: true}, args[16])
	require.Equal(t, []any{sql.NullString{}, sql.NullString{}, sql.NullString{}}, args[38:])

	entry.ClientUserAgent, entry.GatewayUserAgent, entry.UpstreamUserAgent = "client", "gateway", "upstream"
	args = opsInsertErrorLogArgs(&entry)
	require.Equal(t, []any{
		sql.NullString{String: "client", Valid: true},
		sql.NullString{String: "gateway", Valid: true},
		sql.NullString{String: "upstream", Valid: true},
	}, args[38:])

	row := service.OpsErrorLog{UserAgent: entry.UserAgent, ClientUserAgent: entry.ClientUserAgent,
		GatewayUserAgent: entry.GatewayUserAgent, UpstreamUserAgent: entry.UpstreamUserAgent}
	for _, model := range []any{row, service.OpsErrorLogDetail{OpsErrorLog: row}} {
		data, err := json.Marshal(model)
		require.NoError(t, err)
		var fields map[string]any
		require.NoError(t, json.Unmarshal(data, &fields))
		require.Equal(t, "legacy", fields["user_agent"])
		require.Equal(t, "client", fields["client_user_agent"])
		require.Equal(t, "gateway", fields["gateway_user_agent"])
		require.Equal(t, "upstream", fields["upstream_user_agent"])
	}
}

func TestOpsNullableIntPointerDistinguishesNilZeroAndStatus(t *testing.T) {
	missing := opsNullableIntPointer(nil).(sql.NullInt64)
	require.False(t, missing.Valid)

	zeroValue := 0
	zero := opsNullableIntPointer(&zeroValue).(sql.NullInt64)
	require.True(t, zero.Valid)
	require.Zero(t, zero.Int64)

	statusValue := 503
	status := opsNullableIntPointer(&statusValue).(sql.NullInt64)
	require.True(t, status.Valid)
	require.EqualValues(t, 503, status.Int64)
}
