//go:build unit

package service

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/stretchr/testify/require"
)

type opsLogNoiseTestSink struct {
	mu     sync.Mutex
	events []*logger.LogEvent
}

func (s *opsLogNoiseTestSink) WriteLogEvent(event *logger.LogEvent) {
	if event == nil {
		return
	}
	s.mu.Lock()
	s.events = append(s.events, event)
	s.mu.Unlock()
}

func (s *opsLogNoiseTestSink) snapshot() []*logger.LogEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*logger.LogEvent, len(s.events))
	copy(out, s.events)
	return out
}

func TestOpsLogLevelNoiseReduction_WSAndUpstream4xxRouteToWarn(t *testing.T) {
	origWriter := log.Writer()
	origFlags := log.Flags()
	t.Cleanup(func() {
		logger.SetSink(nil)
		log.SetOutput(origWriter)
		log.SetFlags(origFlags)
	})

	require.NoError(t, logger.Init(logger.InitOptions{
		Level:       "debug",
		Format:      "json",
		ServiceName: "sub2api",
		Environment: "test",
		Output: logger.OutputOptions{
			ToStdout: false,
			ToFile:   false,
		},
		Sampling: logger.SamplingOptions{Enabled: false},
	}))

	sink := &opsLogNoiseTestSink{}
	logger.SetSink(sink)

	logOpenAIWSModeWarn(
		"ingress_ws_error_event account_id=%d turn=%d err_code=%s err_type=%s err_message=%s",
		110, 1, "server_is_overloaded", "service_unavailable_err", "upstream error",
	)
	logger.LegacyPrintf(
		"service.openai_gateway",
		openAIUpstreamErrorBodyLogFormat("OpenAI upstream error", http.StatusBadRequest),
		http.StatusBadRequest, int64(42), "openai", "oauth", `{"error":{"message":"invalid"}}`,
	)
	logger.LegacyPrintf(
		"service.openai_gateway",
		openAIUpstreamErrorBodyLogFormat("OpenAI images upstream error", http.StatusForbidden),
		http.StatusForbidden, int64(42), "openai", "oauth", `{"error":{"message":"blocked"}}`,
	)
	logger.LegacyPrintf(
		"service.openai_gateway",
		openAIUpstreamErrorBodyLogFormat("OpenAI upstream error", http.StatusBadGateway),
		http.StatusBadGateway, int64(42), "openai", "oauth", `{"error":{"message":"upstream down"}}`,
	)

	events := sink.snapshot()
	require.Len(t, events, 4)
	require.Equal(t, "warn", events[0].Level)
	require.Contains(t, events[0].Message, "ingress_ws_error_event")
	require.Equal(t, "warn", events[1].Level)
	require.Contains(t, events[1].Message, "OpenAI upstream error 400")
	require.Equal(t, "warn", events[2].Level)
	require.Contains(t, events[2].Message, "OpenAI images upstream error 403")
	require.Equal(t, "error", events[3].Level)
	require.Contains(t, events[3].Message, "OpenAI upstream error 502")
}

type opsCanceledErrorRepoMock struct {
	opsRepoMock
	listErrorLogsErr        error
	getLatestSystemMetricsE error
	listJobHeartbeatsErr    error
}

func (m *opsCanceledErrorRepoMock) ListErrorLogs(_ context.Context, _ *OpsErrorLogFilter) (*OpsErrorLogList, error) {
	if m.listErrorLogsErr != nil {
		return nil, m.listErrorLogsErr
	}
	return &OpsErrorLogList{Errors: []*OpsErrorLog{}, Page: 1, PageSize: 20}, nil
}

func (m *opsCanceledErrorRepoMock) GetLatestSystemMetrics(_ context.Context, _ int) (*OpsSystemMetricsSnapshot, error) {
	if m.getLatestSystemMetricsE != nil {
		return nil, m.getLatestSystemMetricsE
	}
	return &OpsSystemMetricsSnapshot{}, nil
}

func (m *opsCanceledErrorRepoMock) ListJobHeartbeats(_ context.Context) ([]*OpsJobHeartbeat, error) {
	if m.listJobHeartbeatsErr != nil {
		return nil, m.listJobHeartbeatsErr
	}
	return []*OpsJobHeartbeat{}, nil
}

func TestOpsService_ClientCanceledQueriesSuppressErrorLog(t *testing.T) {
	origWriter := log.Writer()
	origFlags := log.Flags()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(origWriter)
		log.SetFlags(origFlags)
	})

	pqCancelErr := errors.New("pq: canceling statement due to user request")
	repo := &opsCanceledErrorRepoMock{
		listErrorLogsErr:        pqCancelErr,
		getLatestSystemMetricsE: pqCancelErr,
		listJobHeartbeatsErr:    pqCancelErr,
	}
	svc := &OpsService{opsRepo: repo}
	now := time.Now().UTC()

	t.Run("GetErrorLogs suppresses canceled client context error", func(t *testing.T) {
		buf.Reset()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := svc.GetErrorLogs(ctx, &OpsErrorLogFilter{})
		require.ErrorIs(t, err, pqCancelErr)
		require.Empty(t, buf.String())
	})

	t.Run("GetDashboardOverview suppresses canceled client context errors", func(t *testing.T) {
		buf.Reset()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := svc.GetDashboardOverview(ctx, &OpsDashboardFilter{
			StartTime: now.Add(-time.Hour),
			EndTime:   now,
		})
		require.NoError(t, err)
		require.Empty(t, buf.String())
	})

	t.Run("GetErrorLogs still logs real database errors", func(t *testing.T) {
		buf.Reset()
		repo.listErrorLogsErr = errors.New("connection refused")
		_, err := svc.GetErrorLogs(context.Background(), &OpsErrorLogFilter{})
		require.Error(t, err)
		require.Contains(t, buf.String(), "[Ops] GetErrorLogs failed: connection refused")
	})

	t.Run("client cancellation does not hide unrelated database failures", func(t *testing.T) {
		buf.Reset()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		repo.listErrorLogsErr = errors.New("connection refused")
		_, err := svc.GetErrorLogs(ctx, &OpsErrorLogFilter{})
		require.Error(t, err)
		require.Contains(t, buf.String(), "[Ops] GetErrorLogs failed: connection refused")
	})

	t.Run("GetErrorLogs still logs deadline exceeded", func(t *testing.T) {
		buf.Reset()
		repo.listErrorLogsErr = context.DeadlineExceeded
		_, err := svc.GetErrorLogs(context.Background(), &OpsErrorLogFilter{})
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Contains(t, buf.String(), "[Ops] GetErrorLogs failed:")
	})
}
