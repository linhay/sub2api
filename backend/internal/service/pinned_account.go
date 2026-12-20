package service

import (
	"context"
	"fmt"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
)

const (
	// HeaderPinnedAccountID 允许管理员 API Key 通过请求头将网关请求严格定向到指定账号 ID。
	// 该能力用于模型指纹探测、单账号连通性诊断等运维场景：
	//   - 仅限管理员（RoleAdmin）API Key 使用；非管理员携带时返回 403
	//   - 严格无回退：目标账号不存在、停用、平台不兼容或已失败排除时直接返回 ErrNoAvailableAccounts
	//   - 不写入、不刷新粘性会话缓存，避免污染正常用户会话路由
	HeaderPinnedAccountID = "X-Sub2API-Account-ID"

	openAIAccountScheduleLayerPinnedAccount = "pinned_account"
)

// WithPinnedAccountID 将管理员指定的直通账号 ID 写入请求上下文。
func WithPinnedAccountID(ctx context.Context, accountID int64) context.Context {
	if ctx == nil || accountID <= 0 {
		return ctx
	}
	return context.WithValue(ctx, ctxkey.PinnedAccountID, accountID)
}

// PinnedAccountIDFromContext 读取请求上下文中的直通目标账号 ID。
func PinnedAccountIDFromContext(ctx context.Context) (int64, bool) {
	if ctx == nil {
		return 0, false
	}
	id, ok := ctx.Value(ctxkey.PinnedAccountID).(int64)
	if !ok || id <= 0 {
		return 0, false
	}
	return id, true
}

func (s *OpenAIGatewayService) selectPinnedAccount(ctx context.Context, excludedIDs map[int64]struct{}) (*Account, error) {
	pinnedID, ok := PinnedAccountIDFromContext(ctx)
	if !ok {
		return nil, ErrNoAvailableAccounts
	}
	if excludedIDs != nil {
		if _, excluded := excludedIDs[pinnedID]; excluded {
			return nil, fmt.Errorf("%w: pinned account %d already excluded", ErrNoAvailableAccounts, pinnedID)
		}
	}
	if s == nil || s.accountRepo == nil {
		return nil, fmt.Errorf("%w: account repository unavailable for pinned account %d", ErrNoAvailableAccounts, pinnedID)
	}
	account, err := s.accountRepo.GetByID(ctx, pinnedID)
	if err != nil || account == nil {
		return nil, fmt.Errorf("%w: pinned account %d not found", ErrNoAvailableAccounts, pinnedID)
	}
	if account.Status != StatusActive {
		return nil, fmt.Errorf("%w: pinned account %d is not active (status=%s)", ErrNoAvailableAccounts, pinnedID, account.Status)
	}
	if !account.IsOpenAICompatible() {
		return nil, fmt.Errorf("%w: pinned account %d platform %s is not OpenAI-compatible", ErrNoAvailableAccounts, pinnedID, account.Platform)
	}
	return account, nil
}

func (s *OpenAIGatewayService) selectPinnedAccountWithSlot(ctx context.Context, groupID *int64, excludedIDs map[int64]struct{}) (*AccountSelectionResult, error) {
	account, err := s.selectPinnedAccount(ctx, excludedIDs)
	if err != nil {
		return nil, err
	}
	result, acquireErr := s.tryAcquireAccountSlot(ctx, account.ID, account.Concurrency)
	if acquireErr == nil && result != nil && result.Acquired {
		return s.newAcquiredSelectionResult(ctx, groupID, account, result.ReleaseFunc)
	}
	if s.concurrencyService != nil {
		cfg := s.schedulingConfig()
		return s.newSelectionResult(ctx, groupID, account, false, nil, &AccountWaitPlan{
			AccountID:      account.ID,
			MaxConcurrency: account.Concurrency,
			Timeout:        cfg.FallbackWaitTimeout,
			MaxWaiting:     cfg.FallbackMaxWaiting,
		})
	}
	return nil, fmt.Errorf("%w: pinned account %d concurrency slot unavailable", ErrNoAvailableAccounts, account.ID)
}

func (s *GatewayService) selectPinnedAccount(ctx context.Context, excludedIDs map[int64]struct{}) (*Account, error) {
	pinnedID, ok := PinnedAccountIDFromContext(ctx)
	if !ok {
		return nil, ErrNoAvailableAccounts
	}
	if excludedIDs != nil {
		if _, excluded := excludedIDs[pinnedID]; excluded {
			return nil, fmt.Errorf("%w: pinned account %d already excluded", ErrNoAvailableAccounts, pinnedID)
		}
	}
	if s == nil || s.accountRepo == nil {
		return nil, fmt.Errorf("%w: account repository unavailable for pinned account %d", ErrNoAvailableAccounts, pinnedID)
	}
	account, err := s.accountRepo.GetByID(ctx, pinnedID)
	if err != nil || account == nil {
		return nil, fmt.Errorf("%w: pinned account %d not found", ErrNoAvailableAccounts, pinnedID)
	}
	if account.Status != StatusActive {
		return nil, fmt.Errorf("%w: pinned account %d is not active (status=%s)", ErrNoAvailableAccounts, pinnedID, account.Status)
	}
	return account, nil
}

func (s *GatewayService) selectPinnedAccountWithSlot(ctx context.Context, groupID *int64, excludedIDs map[int64]struct{}) (*AccountSelectionResult, error) {
	account, err := s.selectPinnedAccount(ctx, excludedIDs)
	if err != nil {
		return nil, err
	}
	result, acquireErr := s.tryAcquireAccountSlot(ctx, account.ID, account.Concurrency)
	if acquireErr == nil && result != nil && result.Acquired {
		return s.newSelectionResult(ctx, groupID, account, true, result.ReleaseFunc, nil)
	}
	if s.concurrencyService != nil {
		cfg := s.schedulingConfig()
		return s.newSelectionResult(ctx, groupID, account, false, nil, &AccountWaitPlan{
			AccountID:      account.ID,
			MaxConcurrency: account.Concurrency,
			Timeout:        cfg.FallbackWaitTimeout,
			MaxWaiting:     cfg.FallbackMaxWaiting,
		})
	}
	return nil, fmt.Errorf("%w: pinned account %d concurrency slot unavailable", ErrNoAvailableAccounts, account.ID)
}
