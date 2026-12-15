package handler

import (
	"context"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/usagestats"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type usageStatsProbe struct {
	dailyUsageRepoStub
	calls   atomic.Int32
	unblock chan struct{}
}

func (p *usageStatsProbe) GetAPIKeyDashboardStats(ctx context.Context, id int64) (*usagestats.UserDashboardStats, error) {
	p.calls.Add(1)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.unblock:
		return &usagestats.UserDashboardStats{TotalRequests: 42}, nil
	}
}
func (p *usageStatsProbe) GetModelStatsWithFilters(context.Context, time.Time, time.Time, int64, int64, int64, int64, *int16, *bool, *int8) ([]usagestats.ModelStat, error) {
	return nil, nil
}

func TestGatewayUsagePartialAndWarm(t *testing.T) {
	p := &usageStatsProbe{unblock: make(chan struct{})}
	h := &GatewayHandler{usageService: service.NewUsageService(p, nil, nil, nil)}
	request := func(used float64) string {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Set(string(middleware.ContextKeyAPIKey), &service.APIKey{ID: 123, Quota: 100, QuotaUsed: used, Status: service.StatusAPIKeyActive})
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: 1})
		c.Request = httptest.NewRequest("GET", "/v1/usage", nil)
		h.Usage(c)
		require.Equal(t, 200, w.Code)
		return w.Body.String()
	}
	start := time.Now()
	body := request(1)
	require.Less(t, time.Since(start), 2*time.Second)
	require.Contains(t, body, `"remaining":99`)
	require.NotContains(t, body, `"usage":`)
	require.Contains(t, body, `"daily_usage":`)
	require.NotContains(t, body, `"model_stats":`)
	close(p.unblock)
	body = request(2)
	require.Contains(t, body, `"requests":42`)
	require.Contains(t, body, `"remaining":98`)
	require.EqualValues(t, 1, p.calls.Load())
}

func TestGatewayUsageCoalesceAndCancel(t *testing.T) {
	var cache usageStatsCache
	key := usageStatsKey{key: 10, user: 5}
	load := func(k usageStatsKey) *usageStatsEntry {
		return cache.load(context.Background(), k, time.Minute, func(ctx context.Context) any { <-ctx.Done(); return nil })
	}
	a, b := load(key), load(key)
	require.Same(t, a, b)
	cache.release(key, a, true)
	select {
	case <-a.done:
		t.Fatal("canceled shared query")
	default:
	}
	for _, k := range []usageStatsKey{{key: 10, user: 6}, {key: 11, user: 5}, {key: 10, user: 5, zone: "UTC"}, {key: 10, user: 5, start: 1}} {
		e := load(k)
		require.NotSame(t, a, e)
		cache.release(k, e, true)
	}
	cache.release(key, b, true)
	select {
	case <-a.done:
	case <-time.After(time.Second):
		t.Fatal("leaked query")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.Nil(t, cache.load(ctx, key, time.Minute, nil))
}

type usageBalanceProbe struct {
	service.UserRepository
	cancel context.CancelFunc
}

func (p usageBalanceProbe) GetByID(ctx context.Context, id int64) (*service.User, error) {
	if p.cancel != nil {
		p.cancel()
		return nil, ctx.Err()
	}
	return nil, service.ErrUserNotFound
}
func TestGatewayUsageBalanceError(t *testing.T) {
	for _, status := range []int{499, 500, 504} {
		ctx, cancel := context.WithCancel(context.Background())
		p := usageBalanceProbe{}
		if status == 499 {
			p.cancel = cancel
		}
		if status == 504 {
			cancel()
			ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("GET", "/v1/usage", nil).WithContext(ctx)
		c.Set(string(middleware.ContextKeyAPIKey), &service.APIKey{ID: 1})
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: 1})
		h := &GatewayHandler{userService: service.NewUserService(p, nil, nil, nil), usageService: service.NewUsageService(nil, nil, nil, nil)}
		h.Usage(c)
		cancel()
		require.Equal(t, status, c.Writer.Status())
		if status == 499 {
			require.Empty(t, w.Body.String())
		}
	}
}
