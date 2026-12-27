//go:build unit

package service

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/platform/codexattestation"
	"github.com/stretchr/testify/require"
)

func requireCodexAttestationHeader(t *testing.T, headers http.Header) map[string]any {
	t.Helper()
	raw := headers.Get(codexOAuthAttestationHeader)
	require.NotEmpty(t, raw)
	require.NotEqual(t, "client-supplied-attestation", raw)
	var envelope struct {
		V int    `json:"v"`
		S int    `json:"s"`
		T string `json:"t"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &envelope))
	require.Equal(t, 1, envelope.V)
	require.Equal(t, 0, envelope.S)
	require.True(t, strings.HasPrefix(envelope.T, "v1."))
	_, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(envelope.T, "v1."))
	require.NoError(t, err)
	return map[string]any{"envelope": envelope, "raw": raw}
}

func TestBuildCodexOAuthAttestationSignalsProfiles(t *testing.T) {
	account := &Account{
		ID:          11,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "acc-1", "chatgpt_user_id": "user-1"},
	}
	mac := buildCodexOAuthAttestationSignals(account, codexOSBucketMac)
	require.Equal(t, "darwin", mac.Platform)
	require.Equal(t, codexattestation.DefaultBundleID, mac.BundleID)
	require.Equal(t, 1, mac.SchemaVersion)
	require.NotEmpty(t, mac.AppSessionID)
	require.GreaterOrEqual(t, mac.ScreenSizeSum, 2340)
	require.Equal(t, float64(2), mac.ScreenScale)
	require.NotEmpty(t, mac.PreferredLanguages)

	windows := buildCodexOAuthAttestationSignals(account, codexOSBucketWindows)
	require.Equal(t, "win32", windows.Platform)
	require.NotEmpty(t, windows.AppSessionID)
	require.NotEmpty(t, windows.PreferredLanguages)
	require.Greater(t, windows.ScreenSizeSum, 0)

	linux := buildCodexOAuthAttestationSignals(account, codexOSBucketLinux)
	require.Equal(t, "linux", linux.Platform)

	// Two local rows for the same upstream ChatGPT account intentionally share
	// an attestation identity; a different upstream account must differ.
	sameNamespace := &Account{
		ID:          999,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "acc-1", "chatgpt_user_id": "user-1"},
	}
	require.Equal(t, mac, buildCodexOAuthAttestationSignals(sameNamespace, codexOSBucketMac))

	otherAccount := &Account{
		ID:          12,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "acc-2", "chatgpt_user_id": "user-2"},
	}
	other := buildCodexOAuthAttestationSignals(otherAccount, codexOSBucketMac)
	require.NotEqual(t, mac.AppSessionID, other.AppSessionID)
}

func TestApplyCodexOAuthAttestationEligibility(t *testing.T) {
	service := &OpenAIGatewayService{}
	oauth := &Account{
		ID:          1,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"chatgpt_account_id": "acc-1", "chatgpt_user_id": "user-1"},
	}
	setupToken := &Account{
		ID:          2,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeSetupToken,
		Credentials: map[string]any{"access_token": "setup-token"},
	}
	agentIdentity := &Account{
		ID:       3,
		Platform: PlatformOpenAI,
		Type:     AccountTypeOAuth,
		Credentials: map[string]any{
			"chatgpt_account_id": "acc-1",
			"auth_mode":          OpenAIAuthModeAgentIdentity,
		},
	}
	apiKey := &Account{ID: 4, Platform: PlatformOpenAI, Type: AccountTypeAPIKey}

	t.Run("OAuth replaces inbound value with generated Desktop attestation", func(t *testing.T) {
		headers := make(http.Header)
		headers.Set(codexOAuthAttestationHeader, "client-supplied-attestation")
		service.applyCodexOAuthAttestation(nil, oauth, headers, codexOSBucketMac)
		requireCodexAttestationHeader(t, headers)
	})

	t.Run("SetupToken uses the same ChatGPT OAuth attestation path", func(t *testing.T) {
		headers := make(http.Header)
		service.applyCodexOAuthAttestation(nil, setupToken, headers, codexOSBucketMac)
		requireCodexAttestationHeader(t, headers)
	})

	t.Run("API key never receives attestation and inbound value is stripped", func(t *testing.T) {
		headers := make(http.Header)
		headers.Set(codexOAuthAttestationHeader, "client-supplied-attestation")
		service.applyCodexOAuthAttestation(nil, apiKey, headers, codexOSBucketMac)
		require.Empty(t, headers.Get(codexOAuthAttestationHeader))
	})

	t.Run("Agent Identity is not a Desktop ChatGPT attestation client", func(t *testing.T) {
		headers := make(http.Header)
		headers.Set(codexOAuthAttestationHeader, "client-supplied-attestation")
		service.applyCodexOAuthAttestation(nil, agentIdentity, headers, codexOSBucketMac)
		require.Empty(t, headers.Get(codexOAuthAttestationHeader))
	})
}
