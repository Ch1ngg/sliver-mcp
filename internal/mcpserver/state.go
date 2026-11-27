package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Ch1ngg/sliver-mcp/internal/state"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var errStateNotConfigured = errors.New("state database is not configured")

type stateAddTargetInput struct {
	Hostname    string `json:"hostname" jsonschema:"target hostname"`
	IP          string `json:"ip,omitempty" jsonschema:"target IP address"`
	OS          string `json:"os,omitempty" jsonschema:"operating system"`
	Domain      string `json:"domain,omitempty" jsonschema:"domain membership"`
	AccessLevel string `json:"access_level,omitempty" jsonschema:"current access level (none/user/admin/system)"`
	Notes       string `json:"notes,omitempty" jsonschema:"free-form notes; Chinese characters are temporarily unsupported"`
}

type stateAddCredInput struct {
	Username       string `json:"username" jsonschema:"username or account name"`
	Secret         string `json:"secret" jsonschema:"password, hash, or key material"`
	Domain         string `json:"domain,omitempty" jsonschema:"credential domain"`
	CredType       string `json:"cred_type,omitempty" jsonschema:"credential type (plaintext/ntlm/kerberos/ssh_key/certificate)"`
	Source         string `json:"source,omitempty" jsonschema:"where the credential was obtained"`
	TargetHostname string `json:"target_hostname,omitempty" jsonschema:"hostname from which the credential was harvested"`
}

type stateCredFilterInput struct {
	Domain   string `json:"domain,omitempty" jsonschema:"optional exact domain filter"`
	CredType string `json:"cred_type,omitempty" jsonschema:"optional exact credential type filter"`
}

type stateAddFindingInput struct {
	Title         string `json:"title" jsonschema:"short finding title"`
	Severity      string `json:"severity,omitempty" jsonschema:"severity (critical/high/medium/low/info)"`
	Description   string `json:"description,omitempty" jsonschema:"detailed description"`
	EvidencePath  string `json:"evidence_path,omitempty" jsonschema:"path to evidence"`
	TargetHostname string `json:"target_hostname,omitempty" jsonschema:"affected target hostname"`
}

type stateFindingFilterInput struct {
	Severity string `json:"severity,omitempty" jsonschema:"optional exact severity filter"`
}

type stateLogAccessInput struct {
	SessionID      string `json:"session_id" jsonschema:"Sliver session or beacon ID"`
	TargetHostname string `json:"target_hostname,omitempty" jsonschema:"accessed target hostname"`
	Method         string `json:"method,omitempty" jsonschema:"access method"`
	Status         string `json:"status,omitempty" jsonschema:"access status (active/lost/cleaned)"`
}

type stateAddPivotInput struct {
	SourceHostname string `json:"source_hostname" jsonschema:"registered source target hostname"`
	DestHostname   string `json:"dest_hostname" jsonschema:"registered destination target hostname"`
	Method         string `json:"method,omitempty" jsonschema:"pivot method"`
	Status         string `json:"status,omitempty" jsonschema:"pivot status (planned/active/completed/failed)"`
}

type stateAutoDiscoverSummary struct {
	Added   int `json:"added"`
	Updated int `json:"updated"`
	Errors  int `json:"errors"`
}

type stateAutoDiscoverOutput struct {
	Status     string                    `json:"status"`
	Count      int                       `json:"count"`
	Message    string                    `json:"message,omitempty"`
	Summary    *stateAutoDiscoverSummary `json:"summary,omitempty"`
	Registered []sessionRegistration     `json:"registered"`
}

func (s *Service) stateAddTarget(ctx context.Context, _ *mcp.CallToolRequest, input stateAddTargetInput) (*mcp.CallToolResult, any, error) {
	if s.state == nil {
		return errorResult(errStateNotConfigured), nil, nil
	}
	if err := validateRequired(input.Hostname, "hostname"); err != nil {
		return errorResult(err), nil, nil
	}
	if input.AccessLevel == "" {
		input.AccessLevel = "none"
	}
	update, err := s.state.AddTarget(ctx, state.Target{
		Hostname: input.Hostname, IP: input.IP, OS: input.OS, Domain: input.Domain,
		AccessLevel: input.AccessLevel, Notes: input.Notes,
	})
	if err != nil {
		return errorResult(err), nil, nil
	}
	action := "Added"
	if update.Action == "updated" {
		action = "Updated"
	}
	return textResult(fmt.Sprintf("%s target '%s' (id=%d).", action, input.Hostname, update.TargetID), false), nil, nil
}

func (s *Service) stateTargets(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
	if s.state == nil {
		return errorResult(errStateNotConfigured), nil, nil
	}
	targets, err := s.state.ListTargets(ctx)
	if err != nil {
		return errorResult(err), nil, nil
	}
	if len(targets) == 0 {
		return textResult("No targets tracked yet.", false), nil, nil
	}
	return jsonResult(targets), nil, nil
}

func (s *Service) stateAddCred(ctx context.Context, _ *mcp.CallToolRequest, input stateAddCredInput) (*mcp.CallToolResult, any, error) {
	if s.state == nil {
		return errorResult(errStateNotConfigured), nil, nil
	}
	if input.CredType == "" {
		input.CredType = "plaintext"
	}
	id, err := s.state.AddCredential(ctx, state.Credential{
		Username: input.Username, Secret: input.Secret, Domain: input.Domain,
		CredType: input.CredType, Source: input.Source,
	}, input.TargetHostname)
	if err != nil {
		return errorResult(err), nil, nil
	}
	return textResult(fmt.Sprintf("Credential logged: %s\\%s (id=%d, type=%s).", input.Domain, input.Username, id, input.CredType), false), nil, nil
}

func (s *Service) stateCreds(ctx context.Context, _ *mcp.CallToolRequest, input stateCredFilterInput) (*mcp.CallToolResult, any, error) {
	if s.state == nil {
		return errorResult(errStateNotConfigured), nil, nil
	}
	credentials, err := s.state.ListCredentials(ctx, input.Domain, input.CredType)
	if err != nil {
		return errorResult(err), nil, nil
	}
	if len(credentials) == 0 {
		return textResult("No credentials logged yet.", false), nil, nil
	}
	return jsonResult(credentials), nil, nil
}

func (s *Service) stateAddFinding(ctx context.Context, _ *mcp.CallToolRequest, input stateAddFindingInput) (*mcp.CallToolResult, any, error) {
	if s.state == nil {
		return errorResult(errStateNotConfigured), nil, nil
	}
	if input.Severity == "" {
		input.Severity = "info"
	}
	id, err := s.state.AddFinding(ctx, state.Finding{
		Title: input.Title, Severity: input.Severity, Description: input.Description, EvidencePath: input.EvidencePath,
	}, input.TargetHostname)
	if err != nil {
		return errorResult(err), nil, nil
	}
	return textResult(fmt.Sprintf("Finding logged: [%s] %s (id=%d).", strings.ToUpper(input.Severity), input.Title, id), false), nil, nil
}

func (s *Service) stateFindings(ctx context.Context, _ *mcp.CallToolRequest, input stateFindingFilterInput) (*mcp.CallToolResult, any, error) {
	if s.state == nil {
		return errorResult(errStateNotConfigured), nil, nil
	}
	findings, err := s.state.ListFindings(ctx, input.Severity)
	if err != nil {
		return errorResult(err), nil, nil
	}
	if len(findings) == 0 {
		return textResult("No findings logged yet.", false), nil, nil
	}
	return jsonResult(findings), nil, nil
}

func (s *Service) stateLogAccess(ctx context.Context, _ *mcp.CallToolRequest, input stateLogAccessInput) (*mcp.CallToolResult, any, error) {
	if s.state == nil {
		return errorResult(errStateNotConfigured), nil, nil
	}
	if input.Status == "" {
		input.Status = "active"
	}
	id, err := s.state.LogAccess(ctx, input.SessionID, input.TargetHostname, input.Method, input.Status)
	if err != nil {
		return errorResult(err), nil, nil
	}
	return textResult(fmt.Sprintf("Access event logged (id=%d): session=%s, status=%s.", id, input.SessionID, input.Status), false), nil, nil
}

func (s *Service) stateSummary(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
	if s.state == nil {
		return errorResult(errStateNotConfigured), nil, nil
	}
	summary, err := s.state.Summary(ctx)
	if err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(summary), nil, nil
}

func (s *Service) stateExport(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
	if s.state == nil {
		return errorResult(errStateNotConfigured), nil, nil
	}
	exported, err := s.state.Export(ctx)
	if err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(exported), nil, nil
}

func (s *Service) stateAddPivot(ctx context.Context, _ *mcp.CallToolRequest, input stateAddPivotInput) (*mcp.CallToolResult, any, error) {
	if s.state == nil {
		return errorResult(errStateNotConfigured), nil, nil
	}
	source, err := s.state.LookupTargetByHostname(ctx, input.SourceHostname)
	if err != nil {
		return errorResult(err), nil, nil
	}
	if source == nil {
		return textResult(fmt.Sprintf("Source target '%s' not found. Add it first with sliver_state_add_target.", input.SourceHostname), false), nil, nil
	}
	dest, err := s.state.LookupTargetByHostname(ctx, input.DestHostname)
	if err != nil {
		return errorResult(err), nil, nil
	}
	if dest == nil {
		return textResult(fmt.Sprintf("Destination target '%s' not found. Add it first with sliver_state_add_target.", input.DestHostname), false), nil, nil
	}
	if input.Status == "" {
		input.Status = "planned"
	}
	id, err := s.state.AddPivot(ctx, state.PivotPath{
		SourceTargetID: source.ID, DestTargetID: dest.ID, Method: input.Method, Status: input.Status,
	})
	if err != nil {
		return errorResult(err), nil, nil
	}
	return textResult(fmt.Sprintf("Pivot path logged: %s -> %s via %s (id=%d).", input.SourceHostname, input.DestHostname, input.Method, id), false), nil, nil
}

func (s *Service) stateAutoDiscover(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
	if s.state == nil {
		return errorResult(errStateNotConfigured), nil, nil
	}
	inventory, err := s.getSessions(ctx)
	if err != nil {
		return errorResult(err), nil, nil
	}
	registered := make([]sessionRegistration, 0, len(inventory.Sessions))
	output := stateAutoDiscoverOutput{Status: "ok", Count: len(inventory.Sessions), Registered: registered}
	if len(inventory.Sessions) == 0 {
		output.Message = "No active sessions to discover."
		return jsonResult(output), nil, nil
	}
	summary := stateAutoDiscoverSummary{}
	for _, session := range inventory.Sessions {
		registration := s.registerSessionTarget(ctx, session, "auto_discover")
		registered = append(registered, registration)
		switch registration.Action {
		case "added":
			summary.Added++
		case "updated":
			summary.Updated++
		default:
			summary.Errors++
		}
	}
	output.Summary = &summary
	output.Registered = registered
	return jsonResult(output), nil, nil
}

func (s *Service) registerStateTools() {
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_state_add_target", Description: "Add or update an engagement target."}, s.stateAddTarget)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_state_targets", Description: "List tracked engagement targets."}, s.stateTargets)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_state_auto_discover", Description: "Register all current session hosts and log access atomically per session."}, s.stateAutoDiscover)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_state_add_cred", Description: "Append harvested credential material to the engagement state."}, s.stateAddCred)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_state_creds", Description: "List credentials with optional domain and type filters."}, s.stateCreds)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_state_add_finding", Description: "Append an engagement finding."}, s.stateAddFinding)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_state_findings", Description: "List findings with an optional severity filter."}, s.stateFindings)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_state_log_access", Description: "Append a session access event."}, s.stateLogAccess)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_state_summary", Description: "Return engagement counts and key statistics."}, s.stateSummary)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_state_export", Description: "Export a consistent five-table engagement snapshot as JSON."}, s.stateExport)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_state_add_pivot", Description: "Append a pivot path between two registered targets."}, s.stateAddPivot)
}
