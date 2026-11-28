package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Ch1ngg/sliver-mcp/assets"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type cleanupRemovalError struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

type cleanupTargetReport struct {
	Deleted            []string              `json:"deleted"`
	NotFound           []string              `json:"not_found"`
	Errors             []cleanupRemovalError `json:"errors"`
	ScheduledTaskCheck any                   `json:"scheduled_task_check"`
	RemainingArtifacts string                `json:"remaining_artifacts"`
}

type killedSession struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
}

type stoppedJob struct {
	ID   uint32 `json:"id"`
	Name string `json:"name"`
}

type fullCleanupReport struct {
	SessionsKilled []killedSession `json:"sessions_killed"`
	JobsStopped    []stoppedJob    `json:"jobs_stopped"`
	Errors         []string        `json:"errors"`
	Status         string          `json:"status"`
}

func parseCleanupManifest(data []byte) ([]string, error) {
	var paths []string
	if err := json.Unmarshal(data, &paths); err != nil {
		return nil, fmt.Errorf("parse embedded cleanup manifest: %w", err)
	}
	if len(paths) != 6 {
		return nil, fmt.Errorf("embedded cleanup manifest must contain exactly six paths, got %d", len(paths))
	}
	for i, path := range paths {
		if strings.TrimSpace(path) == "" {
			return nil, fmt.Errorf("embedded cleanup manifest path %d is empty", i)
		}
	}
	return paths, nil
}

// removeCleanupPath reports whether a non-nil target response was received.
// Only an embedded response error is eligible for file-level not-found mapping.
func (s *Service) removeCleanupPath(ctx context.Context, sessionID, path string) (bool, error) {
	var result *sliverpb.Rm
	err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.Rm(ctx, &sliverpb.RmReq{Path: path, Force: true, Request: sessionRequest(sessionID)})
		return err
	})
	if err != nil {
		return false, err
	}
	if result == nil {
		return false, fmt.Errorf("rm returned no response")
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return true, err
	}
	return true, nil
}

func cleanupPathNotFound(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{"no such file", "file not found", "not found", "cannot find the file", "cannot find the path", "does not exist"} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func (s *Service) cleanupTarget(ctx context.Context, _ *mcp.CallToolRequest, input discoveryInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	paths, err := parseCleanupManifest(assets.CleanupManifest)
	if err != nil {
		return errorResult(err), nil, nil
	}
	report := cleanupTargetReport{
		Deleted: make([]string, 0, len(paths)), NotFound: make([]string, 0), Errors: make([]cleanupRemovalError, 0),
	}
	for _, path := range paths {
		targetResponse, err := s.removeCleanupPath(ctx, input.SessionID, path)
		switch {
		case err == nil:
			report.Deleted = append(report.Deleted, path)
		case targetResponse && cleanupPathNotFound(err):
			report.NotFound = append(report.NotFound, path)
		default:
			report.Errors = append(report.Errors, cleanupRemovalError{Path: path, Error: err.Error()})
		}
	}

	output, checkErr := s.executeOnSession(ctx, input.SessionID, "schtasks", []string{"/query", "/fo", "LIST"})
	if checkErr != nil {
		report.ScheduledTaskCheck = "check failed: " + checkErr.Error()
	} else {
		suspicious := make([]string, 0)
		for _, line := range strings.Split(output, "\n") {
			lower := strings.ToLower(line)
			for _, keyword := range []string{"loader", "payload", "implant", "sliver", "beacon"} {
				if strings.Contains(lower, keyword) {
					suspicious = append(suspicious, strings.TrimSpace(line))
					break
				}
			}
		}
		if len(suspicious) == 0 {
			report.ScheduledTaskCheck = "clean"
		} else {
			report.ScheduledTaskCheck = suspicious
		}
	}

	output, checkErr = s.executeOnSession(ctx, input.SessionID, "cmd.exe", []string{
		"/c", "dir", `C:\Users\Public\*.exe`, `C:\Users\Public\*.bat`, `C:\Users\Public\*.enc`,
	})
	if checkErr != nil {
		report.RemainingArtifacts = "check failed: " + checkErr.Error()
	} else if strings.TrimSpace(output) == "" {
		report.RemainingArtifacts = "none"
	} else {
		report.RemainingArtifacts = strings.TrimSpace(output)
	}
	return jsonResult(report), nil, nil
}

func (s *Service) fullCleanup(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
	report := fullCleanupReport{
		SessionsKilled: make([]killedSession, 0), JobsStopped: make([]stoppedJob, 0), Errors: make([]string, 0),
	}
	inventory, err := s.getSessions(ctx)
	if err != nil {
		report.Errors = append(report.Errors, "list sessions: "+err.Error())
	} else if inventory == nil {
		report.Errors = append(report.Errors, "list sessions: sessions returned no response")
	} else {
		for _, session := range inventory.Sessions {
			if session == nil {
				continue
			}
			if err := s.killImplant(ctx, session.ID, ""); err != nil {
				report.Errors = append(report.Errors, fmt.Sprintf("kill session %s: %v", session.ID, err))
				continue
			}
			report.SessionsKilled = append(report.SessionsKilled, killedSession{ID: session.ID, Hostname: session.Hostname})
		}
	}

	var jobs *clientpb.Jobs
	err = s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		jobs, err = rpc.GetJobs(ctx, &commonpb.Empty{})
		return err
	})
	if err != nil {
		report.Errors = append(report.Errors, "list jobs: "+err.Error())
	} else if jobs == nil {
		report.Errors = append(report.Errors, "list jobs: jobs returned no response")
	} else {
		for _, job := range jobs.Active {
			if job == nil {
				continue
			}
			var stopped *clientpb.KillJob
			err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
				var err error
				stopped, err = rpc.KillJob(ctx, &clientpb.KillJobReq{ID: job.ID})
				return err
			})
			if err != nil {
				report.Errors = append(report.Errors, fmt.Sprintf("kill job %d: %v", job.ID, err))
				continue
			}
			if stopped == nil || !stopped.Success {
				report.Errors = append(report.Errors, fmt.Sprintf("kill job %d: server reported failure", job.ID))
				continue
			}
			report.JobsStopped = append(report.JobsStopped, stoppedJob{ID: job.ID, Name: job.Name})
		}
	}
	report.Status = "cleanup complete"
	if len(report.Errors) > 0 {
		report.Status = "cleanup completed with errors"
	}
	s.clearConsoleCodePages()
	return jsonResult(report), nil, nil
}

func (s *Service) registerCleanupTools() {
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_cleanup_target", Description: "Remove only manifest-approved engagement artifacts and check for persistence."}, s.cleanupTarget)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_full_cleanup", Description: "Kill all active sessions and stop all listener jobs with a partial-failure report."}, s.fullCleanup)
}
