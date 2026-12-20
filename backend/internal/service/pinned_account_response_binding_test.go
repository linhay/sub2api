//go:build unit

package service

import (
	"context"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type pinnedResponseStoreStub struct {
	OpenAIWSStateStore
	bindCalls int
}

func (s *pinnedResponseStoreStub) BindResponseAccount(ctx context.Context, groupID int64, responseID string, accountID int64, ttl time.Duration) error {
	s.bindCalls++
	return nil
}

func TestOpenAIGatewayBindHTTPResponseAccountSkipsPinned(t *testing.T) {
	store := &pinnedResponseStoreStub{}
	svc := &OpenAIGatewayService{
		openaiWSStateStore: store,
	}
	account := &Account{ID: 777, Platform: PlatformOpenAI, Status: StatusActive}
	ginCtx := &gin.Context{}

	pinnedCtx := WithPinnedAccountID(context.Background(), account.ID)
	svc.bindHTTPResponseAccount(pinnedCtx, ginCtx, account, "resp_pinned_1")
	require.Zero(t, store.bindCalls, "pinned request must not bind response_id to account")

	svc.bindHTTPResponseAccount(context.Background(), ginCtx, account, "resp_normal_1")
	require.Equal(t, 1, store.bindCalls, "non-pinned request should still bind response_id to account")
}
