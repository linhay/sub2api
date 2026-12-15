//go:build unit

package service

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestGrokMessagesDisabledTargetEffort(t *testing.T) {
	body := []byte(`{"model":"grok-4.6","max_tokens":32,"thinking":{"type":"disabled"},"messages":[{"role":"user","content":"hi"}]}`)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(body))
	c.Set("api_key", &APIKey{ID: 7992})

	account := healthyGrokOAuthGatewayTestAccount(801, "access-token")
	repo := &grokQuotaAccountRepo{mockAccountRepoForPlatform: &mockAccountRepoForPlatform{
		accountsByID: map[int64]*Account{account.ID: account},
	}}
	upstream := &httpUpstreamRecorder{resp: grokMessagesSSECompletedResponse("resp_messages_image", 0)}
	svc := &OpenAIGatewayService{
		httpUpstream:      upstream,
		grokTokenProvider: NewGrokTokenProvider(repo, nil),
		accountRepo:       repo,
	}

	result, err := svc.ForwardAsAnthropic(context.Background(), c, account, body, "", "")
	require.NoError(t, err)
	require.NotNil(t, result)

	require.Equal(t, "low", gjson.GetBytes(upstream.lastBody, "reasoning.effort").String())
	require.False(t, gjson.GetBytes(upstream.lastBody, "thinking").Exists())
}

func TestGrokTargetEffort(t *testing.T) {
	for _, tc := range []struct{ model, raw, want string }{
		{"grok-4.6", "none", "low"}, {"grok-4.7-latest", "none", "low"}, {"grok-4.6", "high", "high"}, {"grok-4.7", "xhigh", "xhigh"}, {"grok-composer", "none", ""}, {"grok-4.6", "", ""},
	} {
		for _, patch := range []func([]byte, string) ([]byte, error){normalizeGrokChatReasoningEffort, patchGrokResponsesBody} {
			body := []byte(`{"input":"hi"}`)
			if tc.raw != "" {
				body = []byte(`{"input":"hi","reasoning_effort":"` + tc.raw + `"}`)
			}
			out, err := patch(body, tc.model)
			require.NoError(t, err)
			require.Equal(t, tc.want, gjson.GetBytes(out, "reasoning_effort").String(), string(out))
		}
	}
}
