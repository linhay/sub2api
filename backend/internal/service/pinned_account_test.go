//go:build unit

package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/stretchr/testify/require"
)

type pinnedAccountRepoStub struct {
	AccountRepository
	accounts map[int64]*Account
}

func (r *pinnedAccountRepoStub) GetByID(_ context.Context, id int64) (*Account, error) {
	if r == nil || r.accounts == nil {
		return nil, ErrAccountNotFound
	}
	acc, ok := r.accounts[id]
	if !ok || acc == nil {
		return nil, ErrAccountNotFound
	}
	clone := *acc
	return &clone, nil
}

func (r *pinnedAccountRepoStub) ListSchedulableByGroupIDAndPlatform(_ context.Context, _ int64, _ string) ([]Account, error) {
	return r.listAll(), nil
}

func (r *pinnedAccountRepoStub) ListSchedulableByPlatform(_ context.Context, _ string) ([]Account, error) {
	return r.listAll(), nil
}

func (r *pinnedAccountRepoStub) ListSchedulableUngroupedByPlatform(_ context.Context, _ string) ([]Account, error) {
	return r.listAll(), nil
}

func (r *pinnedAccountRepoStub) listAll() []Account {
	out := make([]Account, 0, len(r.accounts))
	for _, acc := range r.accounts {
		if acc != nil {
			out = append(out, *acc)
		}
	}
	return out
}

type pinnedStickyCacheStub struct {
	GatewayCache
	setCalls int
}

func (c *pinnedStickyCacheStub) GetSessionAccountID(_ context.Context, _ int64, _ string) (int64, error) {
	return 0, ErrStickySessionNotFound
}

func (c *pinnedStickyCacheStub) SetSessionAccountID(_ context.Context, _ int64, _ string, _ int64, _ time.Duration) error {
	c.setCalls++
	return nil
}

func (c *pinnedStickyCacheStub) RefreshSessionTTL(_ context.Context, _ int64, _ string, _ time.Duration) error {
	c.setCalls++
	return nil
}

func (c *pinnedStickyCacheStub) DeleteSessionAccountID(_ context.Context, _ int64, _ string) error {
	return nil
}

func TestOpenAIGatewayServicePinnedAccountSelection(t *testing.T) {
	groupID := int64(10)
	highPriority := &Account{
		ID:          1,
		Name:        "high-priority",
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Priority:    1,
		Concurrency: 5,
	}
	pinnedTarget := &Account{
		ID:          2,
		Name:        "pinned-target",
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: false, // 管理员直通允许探测未加入常规调度池的活跃账号
		Priority:    99,
		Concurrency: 5,
	}
	disabledTarget := &Account{
		ID:          3,
		Name:        "disabled-target",
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Status:      StatusDisabled,
		Schedulable: false,
		Concurrency: 5,
	}
	anthropicTarget := &Account{
		ID:          4,
		Name:        "anthropic-target",
		Platform:    PlatformAnthropic,
		Type:        AccountTypeAPIKey,
		Status:      StatusActive,
		Schedulable: true,
		Concurrency: 5,
	}

	repo := &pinnedAccountRepoStub{
		accounts: map[int64]*Account{
			highPriority.ID:    highPriority,
			pinnedTarget.ID:    pinnedTarget,
			disabledTarget.ID:  disabledTarget,
			anthropicTarget.ID: anthropicTarget,
		},
	}
	cache := &pinnedStickyCacheStub{}
	svc := &OpenAIGatewayService{
		accountRepo: repo,
		cache:       cache,
		cfg:         &config.Config{},
	}

	t.Run("scheduler_routes_directly_to_pinned_account", func(t *testing.T) {
		ctx := WithPinnedAccountID(context.Background(), pinnedTarget.ID)
		sel, decision, err := svc.SelectAccountWithScheduler(ctx, &groupID, "", "sess-1", "gpt-5.4", nil, OpenAIUpstreamTransportAny, false)
		require.NoError(t, err)
		require.NotNil(t, sel)
		require.NotNil(t, sel.Account)
		require.Equal(t, pinnedTarget.ID, sel.Account.ID)
		require.True(t, sel.Acquired)
		require.Equal(t, openAIAccountScheduleLayerPinnedAccount, decision.Layer)
		require.Equal(t, pinnedTarget.ID, decision.SelectedAccountID)
		require.Equal(t, 1, decision.CandidateCount)
		require.Zero(t, cache.setCalls, "pinned request must not write sticky session")
	})

	t.Run("load_awareness_and_legacy_route_directly_without_sticky_write", func(t *testing.T) {
		ctx := WithPinnedAccountID(context.Background(), pinnedTarget.ID)
		sel, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "sess-2", "gpt-5.4", nil)
		require.NoError(t, err)
		require.NotNil(t, sel)
		require.Equal(t, pinnedTarget.ID, sel.Account.ID)

		acc, err := svc.SelectAccountForModelWithExclusions(ctx, &groupID, "sess-3", "gpt-5.4", nil)
		require.NoError(t, err)
		require.NotNil(t, acc)
		require.Equal(t, pinnedTarget.ID, acc.ID)

		require.NoError(t, svc.BindStickySession(ctx, &groupID, "sess-4", pinnedTarget.ID))
		require.Zero(t, cache.setCalls, "pinned request must never write sticky session")
	})

	t.Run("strict_no_fallback_when_excluded", func(t *testing.T) {
		ctx := WithPinnedAccountID(context.Background(), pinnedTarget.ID)
		excluded := map[int64]struct{}{pinnedTarget.ID: {}}
		sel, _, err := svc.SelectAccountWithScheduler(ctx, &groupID, "", "sess-1", "gpt-5.4", excluded, OpenAIUpstreamTransportAny, false)
		require.Nil(t, sel)
		require.True(t, errors.Is(err, ErrNoAvailableAccounts))
	})

	t.Run("strict_no_fallback_when_missing_disabled_or_incompatible_platform", func(t *testing.T) {
		for _, id := range []int64{999, disabledTarget.ID, anthropicTarget.ID} {
			ctx := WithPinnedAccountID(context.Background(), id)
			sel, _, err := svc.SelectAccountWithScheduler(ctx, &groupID, "", "sess-1", "gpt-5.4", nil, OpenAIUpstreamTransportAny, false)
			require.Nil(t, sel, "account_id=%d", id)
			require.True(t, errors.Is(err, ErrNoAvailableAccounts), "account_id=%d err=%v", id, err)
		}
	})
}

func TestGatewayServicePinnedAccountSelection(t *testing.T) {
	groupID := int64(20)
	other := &Account{
		ID:          10,
		Name:        "other",
		Platform:    PlatformAnthropic,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Priority:    1,
		Concurrency: 5,
	}
	target := &Account{
		ID:          11,
		Name:        "target",
		Platform:    PlatformAnthropic,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: false,
		Priority:    99,
		Concurrency: 5,
	}
	disabled := &Account{
		ID:       12,
		Name:     "disabled",
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Status:   StatusDisabled,
	}

	repo := &pinnedAccountRepoStub{
		accounts: map[int64]*Account{
			other.ID:    other,
			target.ID:   target,
			disabled.ID: disabled,
		},
	}
	cache := &pinnedStickyCacheStub{}
	svc := &GatewayService{
		accountRepo: repo,
		cache:       cache,
		cfg:         &config.Config{},
	}

	t.Run("routes_directly_and_skips_sticky_writes", func(t *testing.T) {
		ctx := WithPinnedAccountID(context.Background(), target.ID)

		sel, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "sess-a", "claude-sonnet-4-5", nil, "", 1)
		require.NoError(t, err)
		require.NotNil(t, sel)
		require.Equal(t, target.ID, sel.Account.ID)
		require.True(t, sel.Acquired)

		acc, err := svc.SelectAccountForModelWithExclusions(ctx, &groupID, "sess-b", "claude-sonnet-4-5", nil)
		require.NoError(t, err)
		require.NotNil(t, acc)
		require.Equal(t, target.ID, acc.ID)

		require.NoError(t, svc.BindStickySession(ctx, &groupID, "sess-c", target.ID))
		require.NoError(t, svc.BindStickySessionUnlessRebound(ctx, &groupID, "sess-c", target.ID, nil))
		require.NoError(t, svc.BindStickySessionAfterProfitAdmission(ctx, &groupID, "sess-c", target.ID))
		require.Zero(t, cache.setCalls, "pinned request must not write sticky session")
	})

	t.Run("strict_no_fallback_when_excluded_missing_or_disabled", func(t *testing.T) {
		ctx := WithPinnedAccountID(context.Background(), target.ID)
		sel, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "sess-a", "claude-sonnet-4-5", map[int64]struct{}{target.ID: {}}, "", 1)
		require.Nil(t, sel)
		require.True(t, errors.Is(err, ErrNoAvailableAccounts))

		for _, id := range []int64{999, disabled.ID} {
			ctx2 := WithPinnedAccountID(context.Background(), id)
			sel2, err2 := svc.SelectAccountWithLoadAwareness(ctx2, &groupID, "sess-a", "claude-sonnet-4-5", nil, "", 1)
			require.Nil(t, sel2, "account_id=%d", id)
			require.True(t, errors.Is(err2, ErrNoAvailableAccounts), "account_id=%d err=%v", id, err2)
		}
	})
}
