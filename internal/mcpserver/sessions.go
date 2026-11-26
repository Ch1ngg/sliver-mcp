package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Ch1ngg/sliver-mcp/internal/state"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/encoding/protojson"
)

type sessionsInput struct {
	AutoRegister *bool `json:"auto_register,omitempty" jsonschema:"automatically register session hosts in the state database"`
}

type sessionIDInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
}

type beaconIDInput struct {
	BeaconID string `json:"beacon_id" jsonschema:"active beacon ID"`
}

type renameSessionInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
	NewName   string `json:"new_name" jsonschema:"new implant name"`
}

type renameBeaconInput struct {
	BeaconID string `json:"beacon_id" jsonschema:"active beacon ID"`
	NewName  string `json:"new_name" jsonschema:"new implant name"`
}

type sessionOutput struct {
	SessionID     string `json:"session_id"`
	Name          string `json:"name"`
	Hostname      string `json:"hostname"`
	Username      string `json:"username"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	Transport     string `json:"transport"`
	RemoteAddress string `json:"remote_address"`
	PID           int32  `json:"pid"`
	Filename      string `json:"filename"`
	LastCheckin   string `json:"last_checkin"`
}

type stateDBLink struct {
	TargetID    int64  `json:"target_id"`
	AccessLevel string `json:"access_level"`
	Notes       string `json:"notes"`
}

type sessionDetailOutput struct {
	sessionOutput
	AccessLevel string       `json:"access_level"`
	IP          string       `json:"ip"`
	StateDB     *stateDBLink `json:"state_db"`
}

type sessionInfoOutput struct {
	Status  string              `json:"status"`
	Session sessionDetailOutput `json:"session"`
}

type unknownSessionOutput struct {
	Status    string   `json:"status"`
	SessionID string   `json:"session_id"`
	Message   string   `json:"message"`
	Hints     []string `json:"hints"`
}

type sessionRegistration struct {
	Action      string `json:"action"`
	TargetID    int64  `json:"target_id,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	AccessLogID int64  `json:"access_log_id,omitempty"`
	SessionID   string `json:"session_id"`
	Reason      string `json:"reason,omitempty"`
	Message     string `json:"message,omitempty"`
}

type sessionsStateOutput struct {
	AutoRegister bool                  `json:"auto_register"`
	Registered   []sessionRegistration `json:"registered"`
}

type sessionsOutput struct {
	Count    int                `json:"count"`
	Sessions []sessionOutput    `json:"sessions"`
	Message  string             `json:"message,omitempty"`
	StateDB  sessionsStateOutput `json:"state_db"`
}

type beaconOutput struct {
	BeaconID      string `json:"beacon_id"`
	Name          string `json:"name"`
	Hostname      string `json:"hostname"`
	Username      string `json:"username"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	Transport     string `json:"transport"`
	RemoteAddress string `json:"remote_address"`
	Interval      int64  `json:"interval"`
	Jitter        int64  `json:"jitter"`
	NextCheckin   string `json:"next_checkin"`
}

func formatTimestamp(timestamp int64) string {
	if timestamp == 0 {
		return ""
	}
	if timestamp > 1_000_000_000_000_000 {
		timestamp /= 1_000_000_000
	}
	return time.Unix(timestamp, 0).UTC().Format("2006-01-02 15:04:05 UTC")
}

func sessionObject(session *clientpb.Session) sessionOutput {
	return sessionOutput{
		SessionID: session.ID, Name: session.Name, Hostname: session.Hostname, Username: session.Username,
		OS: session.OS, Arch: session.Arch, Transport: session.Transport, RemoteAddress: session.RemoteAddress,
		PID: session.PID, Filename: session.Filename, LastCheckin: formatTimestamp(session.LastCheckin),
	}
}

func inferAccessLevel(username string) string {
	lower := strings.ToLower(username)
	if username == "" {
		return "none"
	}
	if strings.Contains(lower, "system") || strings.Contains(lower, `nt authority\system`) {
		return "system"
	}
	if strings.Contains(lower, "administrator") {
		return "admin"
	}
	return "user"
}

func remoteIP(address string) string {
	if address == "" {
		return ""
	}
	host := address
	if colon := strings.LastIndex(host, ":"); colon >= 0 {
		host = host[:colon]
	}
	return strings.Trim(host, "[]")
}

func effectiveHostname(session *clientpb.Session) string {
	if session.Hostname != "" {
		return session.Hostname
	}
	return session.Name
}

func validateRequired(value, name string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s is required", name)
	}
	return nil
}

func (s *Service) getSessions(ctx context.Context) (*clientpb.Sessions, error) {
	var sessions *clientpb.Sessions
	err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		sessions, err = rpc.GetSessions(ctx, &commonpb.Empty{})
		return err
	})
	return sessions, err
}

func (s *Service) registerSessionTarget(ctx context.Context, session *clientpb.Session) sessionRegistration {
	registration := sessionRegistration{SessionID: session.ID}
	if s.state == nil {
		registration.Action = "error"
		registration.Message = "state database is not configured"
		return registration
	}
	hostname := effectiveHostname(session)
	osName := ""
	if session.OS != "" {
		osName = session.OS + "/" + session.Arch
	}
	sessionID := session.ID
	if len(sessionID) > 8 {
		sessionID = sessionID[:8]
	}
	update, err := s.state.UpsertTarget(ctx, state.Target{
		Hostname: hostname, IP: remoteIP(session.RemoteAddress), OS: osName,
		AccessLevel: inferAccessLevel(session.Username),
		Notes:       fmt.Sprintf("Auto-registered from session %s", sessionID),
	})
	if err != nil {
		registration.Action = "error"
		registration.Message = err.Error()
		return registration
	}
	registration.Action = update.Action
	registration.TargetID = update.TargetID
	registration.Hostname = update.Hostname
	registration.Reason = update.Reason
	if (update.Action == "added" || update.Action == "updated") && hostname != "" {
		registration.AccessLogID, err = s.state.LogAccess(ctx, session.ID, hostname, "session_discovered", "active")
		if err != nil {
			return sessionRegistration{Action: "error", SessionID: session.ID, Message: err.Error()}
		}
	}
	return registration
}

func (s *Service) sessions(ctx context.Context, _ *mcp.CallToolRequest, input sessionsInput) (*mcp.CallToolResult, any, error) {
	inventory, err := s.getSessions(ctx)
	if err != nil {
		return errorResult(err), nil, nil
	}
	autoRegister := input.AutoRegister == nil || *input.AutoRegister
	rows := make([]sessionOutput, 0, len(inventory.Sessions))
	registrations := make([]sessionRegistration, 0)
	for _, session := range inventory.Sessions {
		rows = append(rows, sessionObject(session))
		if autoRegister {
			registrations = append(registrations, s.registerSessionTarget(ctx, session))
		}
	}
	output := sessionsOutput{
		Count: len(rows), Sessions: rows,
		StateDB: sessionsStateOutput{AutoRegister: autoRegister, Registered: registrations},
	}
	if len(rows) == 0 {
		output.Message = "No active sessions."
	}
	return jsonResult(output), nil, nil
}

func (s *Service) sessionInfo(ctx context.Context, _ *mcp.CallToolRequest, input sessionIDInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	inventory, err := s.getSessions(ctx)
	if err != nil {
		return errorResult(err), nil, nil
	}
	var match *clientpb.Session
	for _, session := range inventory.Sessions {
		if session.ID == input.SessionID {
			match = session
			break
		}
	}
	if match == nil {
		return jsonResult(unknownSessionOutput{
			Status: "not_found", SessionID: input.SessionID, Message: "Session not found among active sessions.",
			Hints: []string{"Run sliver_sessions to list currently active session IDs.", "The session may have died; check beacons with sliver_beacons."},
		}), nil, nil
	}
	detail := sessionDetailOutput{
		sessionOutput: sessionObject(match), AccessLevel: inferAccessLevel(match.Username), IP: remoteIP(match.RemoteAddress),
	}
	if s.state != nil {
		target, err := s.state.LookupTargetByHostname(ctx, effectiveHostname(match))
		if err != nil {
			return errorResult(err), nil, nil
		}
		if target != nil {
			detail.StateDB = &stateDBLink{TargetID: target.ID, AccessLevel: target.AccessLevel, Notes: target.Notes}
		}
	}
	return jsonResult(sessionInfoOutput{Status: "ok", Session: detail}), nil, nil
}

func (s *Service) beacons(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
	var inventory *clientpb.Beacons
	err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		inventory, err = rpc.GetBeacons(ctx, &commonpb.Empty{})
		return err
	})
	if err != nil {
		return errorResult(err), nil, nil
	}
	if len(inventory.Beacons) == 0 {
		return textResult("No active beacons.", false), nil, nil
	}
	rows := make([]beaconOutput, 0, len(inventory.Beacons))
	for _, beacon := range inventory.Beacons {
		rows = append(rows, beaconOutput{
			BeaconID: beacon.ID, Name: beacon.Name, Hostname: beacon.Hostname, Username: beacon.Username,
			OS: beacon.OS, Arch: beacon.Arch, Transport: beacon.Transport, RemoteAddress: beacon.RemoteAddress,
			Interval: beacon.Interval, Jitter: beacon.Jitter, NextCheckin: formatTimestamp(beacon.NextCheckin),
		})
	}
	return jsonResult(rows), nil, nil
}

func (s *Service) killImplant(ctx context.Context, sessionID, beaconID string) error {
	return s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		_, err := rpc.Kill(ctx, &sliverpb.KillReq{Request: &commonpb.Request{SessionID: sessionID, BeaconID: beaconID}})
		return err
	})
}

func (s *Service) killSession(ctx context.Context, _ *mcp.CallToolRequest, input sessionIDInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	if err := s.killImplant(ctx, input.SessionID, ""); err != nil {
		return textResult(fmt.Sprintf("Failed to kill session %s: %v", input.SessionID, err), true), nil, nil
	}
	return textResult(fmt.Sprintf("Session %s killed.", input.SessionID), false), nil, nil
}

func (s *Service) killBeacon(ctx context.Context, _ *mcp.CallToolRequest, input beaconIDInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.BeaconID, "beacon_id"); err != nil {
		return errorResult(err), nil, nil
	}
	if err := s.killImplant(ctx, "", input.BeaconID); err != nil {
		return textResult(fmt.Sprintf("Failed to kill beacon %s: %v", input.BeaconID, err), true), nil, nil
	}
	return textResult(fmt.Sprintf("Beacon %s killed.", input.BeaconID), false), nil, nil
}

func (s *Service) renameSession(ctx context.Context, _ *mcp.CallToolRequest, input renameSessionInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	if err := validateRequired(input.NewName, "new_name"); err != nil {
		return errorResult(err), nil, nil
	}
	err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		_, err := rpc.Rename(ctx, &clientpb.RenameReq{SessionID: input.SessionID, Name: input.NewName})
		return err
	})
	if err != nil {
		return textResult(fmt.Sprintf("rename_session failed: %v", err), true), nil, nil
	}
	return textResult(fmt.Sprintf("Session %s renamed to '%s'.", input.SessionID, input.NewName), false), nil, nil
}

func (s *Service) renameBeacon(ctx context.Context, _ *mcp.CallToolRequest, input renameBeaconInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.BeaconID, "beacon_id"); err != nil {
		return errorResult(err), nil, nil
	}
	if err := validateRequired(input.NewName, "new_name"); err != nil {
		return errorResult(err), nil, nil
	}
	err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		_, err := rpc.Rename(ctx, &clientpb.RenameReq{BeaconID: input.BeaconID, Name: input.NewName})
		return err
	})
	if err != nil {
		return textResult(fmt.Sprintf("rename_beacon failed: %v", err), true), nil, nil
	}
	return textResult(fmt.Sprintf("Beacon %s renamed to '%s'.", input.BeaconID, input.NewName), false), nil, nil
}

func (s *Service) sessionsResource(ctx context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	inventory, err := s.getSessions(ctx)
	if err != nil {
		return nil, err
	}
	encodedInventory, err := protojson.Marshal(inventory)
	if err != nil {
		return nil, fmt.Errorf("encode session inventory: %w", err)
	}
	encoded, err := json.MarshalIndent(struct {
		Status   string          `json:"status"`
		Sessions json.RawMessage `json:"sessions"`
	}{Status: "ok", Sessions: encodedInventory}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode sessions resource: %w", err)
	}
	return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{
		URI: "sliver://sessions", MIMEType: "application/json", Text: string(encoded),
	}}}, nil
}

func (s *Service) registerSessionTools() {
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_sessions", Description: "List active sessions and optionally register their targets."}, s.sessions)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_session_info", Description: "Return detailed session information and state DB linkage."}, s.sessionInfo)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_beacons", Description: "List active Sliver beacons."}, s.beacons)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_kill_session", Description: "Terminate an active session."}, s.killSession)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_kill_beacon", Description: "Terminate an active beacon."}, s.killBeacon)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_rename_session", Description: "Rename a session."}, s.renameSession)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_rename_beacon", Description: "Rename a beacon."}, s.renameBeacon)
	s.Server.AddResource(&mcp.Resource{
		URI: "sliver://sessions", Name: "sessions", Title: "Live Sliver sessions",
		Description: "Current interactive Sliver session inventory.", MIMEType: "application/json",
	}, s.sessionsResource)
}
