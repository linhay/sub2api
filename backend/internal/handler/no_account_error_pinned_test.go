//go:build unit

package handler

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Wei-Shaw/sub2api/internal/service"
)

func TestClassifyNoAccountErrorPinnedPreservesReason(t *testing.T) {
	groupID := int64(42)
	apiKey := &service.APIKey{GroupID: &groupID}
	diag := &fakeDiagnoser{
		resp: service.ModelAvailabilityDiagnosis{
			HasAccountsInPool: true,
			HasModelSupport:   false,
		},
	}

	ctx := service.WithPinnedAccountID(context.Background(), 777)
	got := classifyNoAccountError(ctx, diag, apiKey, "gpt-5", "gpt-5", service.PlatformOpenAI)

	require.Equal(t, 503, got.Status)
	require.Equal(t, "api_error", got.ErrType)
	require.False(t, got.ModelNotFound)
	require.Equal(t, "Pinned account 777 is unavailable", got.Message)
	require.Empty(t, diag.calls, "pinned failure must not be misclassified via group model availability diagnosis")
}
