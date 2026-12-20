//go:build unit

package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestAPIKeyAuthPinnedAccountHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)

	adminKey := &service.APIKey{
		ID:     101,
		UserID: 1,
		Key:    "sk-admin-key",
		Status: service.StatusActive,
		User: &service.User{
			ID:          1,
			Role:        service.RoleAdmin,
			Status:      service.StatusActive,
			Balance:     100,
			Concurrency: 5,
		},
	}
	userKey := &service.APIKey{
		ID:     102,
		UserID: 2,
		Key:    "sk-user-key",
		Status: service.StatusActive,
		User: &service.User{
			ID:          2,
			Role:        service.RoleUser,
			Status:      service.StatusActive,
			Balance:     100,
			Concurrency: 5,
		},
	}

	repo := &stubApiKeyRepo{
		getByKey: func(_ context.Context, key string) (*service.APIKey, error) {
			switch key {
			case adminKey.Key:
				clone := *adminKey
				u := *adminKey.User
				clone.User = &u
				return &clone, nil
			case userKey.Key:
				clone := *userKey
				u := *userKey.User
				clone.User = &u
				return &clone, nil
			default:
				return nil, service.ErrAPIKeyNotFound
			}
		},
	}

	newRouter := func(runMode string, google bool) (*gin.Engine, *int64, *bool) {
		cfg := &config.Config{RunMode: runMode}
		apiKeySvc := service.NewAPIKeyService(repo, nil, nil, nil, nil, nil, cfg)
		r := gin.New()
		if google {
			r.Use(APIKeyAuthWithSubscriptionGoogle(apiKeySvc, nil, cfg))
		} else {
			r.Use(gin.HandlerFunc(NewAPIKeyAuthMiddleware(apiKeySvc, nil, cfg)))
		}
		var gotID int64
		var gotOK bool
		r.GET("/t", func(c *gin.Context) {
			gotID, gotOK = service.PinnedAccountIDFromContext(c.Request.Context())
			c.Status(http.StatusOK)
		})
		return r, &gotID, &gotOK
	}

	t.Run("admin_valid_header_sets_context_standard_mode", func(t *testing.T) {
		r, gotID, gotOK := newRouter(config.RunModeStandard, false)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/t", nil)
		req.Header.Set("x-api-key", adminKey.Key)
		req.Header.Set(service.HeaderPinnedAccountID, "42")
		r.ServeHTTP(w, req)

		require.Equal(t, http.StatusOK, w.Code)
		require.True(t, *gotOK)
		require.Equal(t, int64(42), *gotID)
	})

	t.Run("admin_valid_header_sets_context_simple_mode", func(t *testing.T) {
		r, gotID, gotOK := newRouter(config.RunModeSimple, false)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/t", nil)
		req.Header.Set("x-api-key", adminKey.Key)
		req.Header.Set(service.HeaderPinnedAccountID, " 77 ")
		r.ServeHTTP(w, req)

		require.Equal(t, http.StatusOK, w.Code)
		require.True(t, *gotOK)
		require.Equal(t, int64(77), *gotID)
	})

	t.Run("non_admin_rejected_with_403", func(t *testing.T) {
		r, _, gotOK := newRouter(config.RunModeStandard, false)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/t", nil)
		req.Header.Set("x-api-key", userKey.Key)
		req.Header.Set(service.HeaderPinnedAccountID, "42")
		r.ServeHTTP(w, req)

		require.Equal(t, http.StatusForbidden, w.Code)
		requireAPIKeyAuthError(t, w, "PINNED_ACCOUNT_FORBIDDEN", "Only admin API keys can use "+service.HeaderPinnedAccountID)
		require.False(t, *gotOK)
	})

	t.Run("invalid_header_values_rejected_with_400", func(t *testing.T) {
		for _, bad := range []string{"0", "-5", "abc", "12.3"} {
			r, _, gotOK := newRouter(config.RunModeStandard, false)
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/t", nil)
			req.Header.Set("x-api-key", adminKey.Key)
			req.Header.Set(service.HeaderPinnedAccountID, bad)
			r.ServeHTTP(w, req)

			require.Equal(t, http.StatusBadRequest, w.Code, "value=%q", bad)
			requireAPIKeyAuthError(t, w, "INVALID_PINNED_ACCOUNT_ID", service.HeaderPinnedAccountID+" must be a positive integer")
			require.False(t, *gotOK)
		}
	})

	t.Run("absent_header_leaves_context_unset", func(t *testing.T) {
		r, gotID, gotOK := newRouter(config.RunModeStandard, false)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/t", nil)
		req.Header.Set("x-api-key", userKey.Key)
		r.ServeHTTP(w, req)

		require.Equal(t, http.StatusOK, w.Code)
		require.False(t, *gotOK)
		require.Zero(t, *gotID)
	})

	t.Run("google_middleware_enforces_and_sets_pinned_account", func(t *testing.T) {
		r, _, gotOK := newRouter(config.RunModeStandard, true)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/t", nil)
		req.Header.Set("x-goog-api-key", userKey.Key)
		req.Header.Set(service.HeaderPinnedAccountID, "42")
		r.ServeHTTP(w, req)
		require.Equal(t, http.StatusForbidden, w.Code)
		require.False(t, *gotOK)

		r2, gotID2, gotOK2 := newRouter(config.RunModeStandard, true)
		w2 := httptest.NewRecorder()
		req2 := httptest.NewRequest(http.MethodGet, "/t", nil)
		req2.Header.Set("x-goog-api-key", adminKey.Key)
		req2.Header.Set(service.HeaderPinnedAccountID, "88")
		r2.ServeHTTP(w2, req2)
		require.Equal(t, http.StatusOK, w2.Code)
		require.True(t, *gotOK2)
		require.Equal(t, int64(88), *gotID2)
	})
}
