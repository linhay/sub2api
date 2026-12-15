package handler

import (
	"context"
	"sync"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/timezone"
	"github.com/Wei-Shaw/sub2api/internal/pkg/usagestats"
	"github.com/gin-gonic/gin"
)

// Only optional statistics are shared. Never cache a quota, subscription or balance.
type usageStatsKey struct {
	user, key  int64
	field      string
	start, end int64
	zone       string
}
type usageStatsEntry struct {
	done    chan struct{}
	value   any
	expires time.Time
	cancel  context.CancelFunc
	waiters int
}
type usageStatsCache struct {
	mu      sync.Mutex
	entries map[usageStatsKey]*usageStatsEntry
	active  int
}

const (
	usageCacheSize  = 512
	usageMaxQueries = 8
	usageWait       = 850 * time.Millisecond
	usageQueryLimit = 15 * time.Second
)

// Coalesce each section independently across requests. Successful responses
// may leave a bounded fill running, but the last disconnected caller cancels it.
func (cache *usageStatsCache) load(ctx context.Context, key usageStatsKey, ttl time.Duration, query func(context.Context) any) *usageStatsEntry {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if ctx.Err() != nil {
		return nil
	}
	if cache.entries == nil {
		cache.entries = make(map[usageStatsKey]*usageStatsEntry)
	}
	now := time.Now()
	if e := cache.entries[key]; e != nil {
		if e.cancel != nil || now.Before(e.expires) {
			e.waiters++
			return e
		}
		delete(cache.entries, key)
	}
	if cache.active >= usageMaxQueries {
		return nil
	}
	if len(cache.entries) >= usageCacheSize {
		var oldest usageStatsKey
		var expires time.Time
		for k, e := range cache.entries {
			if e.cancel == nil && (expires.IsZero() || e.expires.Before(expires)) {
				oldest, expires = k, e.expires
			}
		}
		delete(cache.entries, oldest)
	}
	qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), usageQueryLimit)
	e := &usageStatsEntry{done: make(chan struct{}), cancel: cancel, waiters: 1}
	cache.entries[key] = e
	cache.active++
	go func() {
		defer cancel()
		value := query(qctx)
		cache.mu.Lock()
		defer cache.mu.Unlock()
		cache.active--
		e.cancel = nil
		if value == nil || qctx.Err() != nil {
			if cache.entries[key] == e {
				delete(cache.entries, key)
			}
		} else {
			e.value = value
			e.expires = time.Now().Add(ttl)
		}
		close(e.done)
	}()
	return e
}

func (cache *usageStatsCache) release(key usageStatsKey, e *usageStatsEntry, disconnected bool) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	e.waiters--
	if disconnected && e.waiters == 0 && e.cancel != nil {
		delete(cache.entries, key)
		e.cancel()
	}
}

func (h *GatewayHandler) addUsageStats(ctx context.Context, resp gin.H, user, id int64, start, end, dailyStart, dailyEnd time.Time) {
	// Default model windows slide with now. Bucket them within the TTL
	// while keeping explicit midnight boundaries distinct.
	bucket := func(t time.Time) int64 {
		if t.Hour() == 0 && t.Minute() == 0 && t.Second() == 0 && t.Nanosecond() == 0 {
			return t.Unix()
		}
		return t.Truncate(time.Minute).Unix() + 1
	}
	entries := make(map[usageStatsKey]*usageStatsEntry, 3)
	summary := usageStatsKey{user, id, "usage", timezone.Today().Unix(), 0, ""}
	daily := usageStatsKey{user, id, "daily_usage", dailyStart.Unix(), dailyEnd.Unix(), dailyStart.Location().String()}
	models := usageStatsKey{user, id, "model_stats", bucket(start), bucket(end), start.Location().String()}
	entries[summary] = h.usageCache.load(ctx, summary, 15*time.Second, func(q context.Context) any {
		if data := h.buildUsageData(q, id); data != nil {
			return data
		}
		return nil
	})
	entries[daily] = h.usageCache.load(ctx, daily, time.Minute, func(q context.Context) any {
		stats, err := h.usageService.GetAPIKeyDailyUsage(q, user, id, dailyStart, dailyEnd)
		if err != nil {
			return nil
		}
		return stats
	})
	entries[models] = h.usageCache.load(ctx, models, time.Minute, func(q context.Context) any {
		stats, err := h.usageService.GetAPIKeyModelStats(q, id, start, end)
		if err != nil {
			return nil
		}
		return stats
	})
	wait, cancel := context.WithTimeout(ctx, usageWait)
	defer cancel()
	for key, e := range entries {
		if e == nil {
			continue
		}
		select {
		case <-e.done:
		case <-wait.Done():
		}
		// Always collect already finished sections, even when another one timed out.
		select {
		case <-e.done:
			if models, ok := e.value.([]usagestats.ModelStat); e.value != nil && (!ok || len(models) > 0) {
				resp[key.field] = e.value
			}
		default:
		}
		h.usageCache.release(key, e, ctx.Err() != nil)
	}
}
