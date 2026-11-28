package mcpserver

import (
	"context"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type helpCatalogEntry struct {
	Tool    string `json:"tool"`
	Purpose string `json:"purpose"`
}

var helpCatalog = map[string][]helpCatalogEntry{
	"connection": {
		{Tool: "sliver_status", Purpose: "Check gRPC connection and server version"},
		{Tool: "sliver_reconnect", Purpose: "Force-reset stale gRPC connection"},
		{Tool: "sliver_help", Purpose: "List all tools by category with descriptions"},
		{Tool: "sliver_jobs", Purpose: "List active listeners and jobs"},
		{Tool: "sliver_start_https_listener", Purpose: "Start HTTPS C2 listener"},
		{Tool: "sliver_start_http_listener", Purpose: "Start HTTP C2 listener"},
		{Tool: "sliver_start_dns_listener", Purpose: "Start DNS C2 listener"},
		{Tool: "sliver_stop_job", Purpose: "Kill a listener/job by ID"},
		{Tool: "sliver_operators", Purpose: "List connected teamserver operators"},
	},
	"sessions": {
		{Tool: "sliver_sessions", Purpose: "List active sessions; auto-registers targets in state DB"},
		{Tool: "sliver_session_info", Purpose: "Detailed JSON info for one session"},
		{Tool: "sliver_beacons", Purpose: "List active beacons"},
		{Tool: "sliver_kill_session", Purpose: "Terminate a session"},
		{Tool: "sliver_kill_beacon", Purpose: "Terminate a beacon"},
		{Tool: "sliver_rename_session", Purpose: "Rename a session"},
		{Tool: "sliver_rename_beacon", Purpose: "Rename a beacon"},
	},
	"implant_generation": {
		{Tool: "sliver_generate", Purpose: "Generate a new implant payload"},
		{Tool: "sliver_regenerate_implant", Purpose: "Re-download a prior implant build"},
		{Tool: "sliver_implant_builds", Purpose: "List saved implant builds"},
	},
	"remote_execution": {
		{Tool: "sliver_execute", Purpose: "Run a command on the target"},
		{Tool: "sliver_execute_assembly", Purpose: "Execute .NET assembly in-memory"},
		{Tool: "sliver_execute_shellcode", Purpose: "Execute shellcode in-memory"},
		{Tool: "sliver_sideload", Purpose: "DLL sideloading execution"},
		{Tool: "sliver_execute_bof", Purpose: "Execute BOF/COFF object with packed arguments"},
		{Tool: "sliver_get_system", Purpose: "Elevate to SYSTEM via named pipe impersonation"},
		{Tool: "sliver_make_token", Purpose: "Create an access token from credentials"},
		{Tool: "sliver_run_as", Purpose: "Run a command as another user"},
		{Tool: "sliver_impersonate", Purpose: "Impersonate a logged-on user"},
		{Tool: "sliver_revert_to_self", Purpose: "Revert token impersonation"},
		{Tool: "sliver_migrate", Purpose: "Migrate implant to another process"},
		{Tool: "sliver_terminate_process", Purpose: "Kill a remote process by PID"},
		{Tool: "sliver_process_dump", Purpose: "Dump process memory (LSASS, etc.)"},
	},
	"filesystem": {
		{Tool: "sliver_ls", Purpose: "List remote directory"},
		{Tool: "sliver_cd", Purpose: "Change remote working directory"},
		{Tool: "sliver_pwd", Purpose: "Get remote working directory"},
		{Tool: "sliver_upload", Purpose: "Upload file to target"},
		{Tool: "sliver_download", Purpose: "Download file from target"},
		{Tool: "sliver_rm", Purpose: "Delete remote file/directory"},
		{Tool: "sliver_mkdir", Purpose: "Create remote directory"},
		{Tool: "sliver_screenshot", Purpose: "Capture target desktop screenshot"},
	},
	"process_network": {
		{Tool: "sliver_ps", Purpose: "List remote processes"},
		{Tool: "sliver_netstat", Purpose: "Show network connections"},
		{Tool: "sliver_ifconfig", Purpose: "Show network interfaces"},
	},
	"registry_services": {
		{Tool: "sliver_registry_read", Purpose: "Read a registry key/value"},
		{Tool: "sliver_registry_write", Purpose: "Write a registry value"},
		{Tool: "sliver_registry_create_key", Purpose: "Create a registry key"},
		{Tool: "sliver_start_service", Purpose: "Start a Windows service"},
		{Tool: "sliver_stop_service", Purpose: "Stop a Windows service"},
		{Tool: "sliver_remove_service", Purpose: "Remove a Windows service"},
		{Tool: "sliver_get_env", Purpose: "Read environment variable(s)"},
		{Tool: "sliver_set_env", Purpose: "Set an environment variable"},
	},
	"evasion": {
		{Tool: "sliver_encrypt_shellcode", Purpose: "Encrypt shellcode with evasion scripts"},
		{Tool: "sliver_build_loaders", Purpose: "Build remote/local loader binaries"},
		{Tool: "sliver_evasion_pipeline", Purpose: "Full encrypt-and-load pipeline"},
		{Tool: "sliver_preflight_defender", Purpose: "Scan a file with Windows Defender"},
	},
	"post_exploitation": {
		{Tool: "sliver_discovery", Purpose: "Full host discovery with structured summary"},
		{Tool: "sliver_lateral_check", Purpose: "Test lateral movement reachability to an IP"},
		{Tool: "sliver_collect_evidence", Purpose: "Screenshot, discovery, and file collection"},
		{Tool: "sliver_opsec_check", Purpose: "Scan for EDR/AV processes on target"},
	},
	"pivoting": {
		{Tool: "sliver_socks_start", Purpose: "Start SOCKS5 proxy through session"},
		{Tool: "sliver_socks_stop", Purpose: "Stop SOCKS5 proxy"},
		{Tool: "sliver_portfwd_add", Purpose: "Add a port forward"},
		{Tool: "sliver_portfwd_list", Purpose: "List port forwards"},
		{Tool: "sliver_portfwd_rm", Purpose: "Remove a port forward"},
	},
	"state_database": {
		{Tool: "sliver_state_add_target", Purpose: "Add/update a tracked target"},
		{Tool: "sliver_state_targets", Purpose: "List all tracked targets"},
		{Tool: "sliver_state_auto_discover", Purpose: "Auto-populate state DB from all sessions"},
		{Tool: "sliver_state_add_cred", Purpose: "Log a harvested credential"},
		{Tool: "sliver_state_creds", Purpose: "List logged credentials"},
		{Tool: "sliver_state_add_finding", Purpose: "Log an engagement finding"},
		{Tool: "sliver_state_findings", Purpose: "List findings"},
		{Tool: "sliver_state_log_access", Purpose: "Log an access event"},
		{Tool: "sliver_state_summary", Purpose: "Dashboard counts and stats"},
		{Tool: "sliver_state_export", Purpose: "Export full state as JSON"},
		{Tool: "sliver_state_add_pivot", Purpose: "Record a pivot path between targets"},
	},
	"cleanup": {
		{Tool: "sliver_cleanup_target", Purpose: "Remove artifacts from a target"},
		{Tool: "sliver_full_cleanup", Purpose: "Kill all sessions and stop listeners"},
	},
	"hosting": {
		{Tool: "sliver_website_add", Purpose: "Host a file on the C2 web server"},
		{Tool: "sliver_websites", Purpose: "List hosted website content"},
	},
	"playbooks": {
		{Tool: "sliver_playbook_initial_recon", Purpose: "Initial recon with summary and state DB logging"},
		{Tool: "sliver_playbook_privesc_check", Purpose: "Privilege escalation assessment"},
		{Tool: "sliver_playbook_cred_harvest", Purpose: "Credential store enumeration"},
		{Tool: "sliver_playbook_persist_check", Purpose: "Persistence location assessment"},
	},
}

type helpInput struct {
	Category string `json:"category,omitempty" jsonschema:"case-insensitive partial category name"`
}

func sortedCatalogCategories(catalog map[string][]helpCatalogEntry) []string {
	categories := make([]string, 0, len(catalog))
	for category := range catalog {
		categories = append(categories, category)
	}
	sort.Strings(categories)
	return categories
}

func (s *Service) help(_ context.Context, _ *mcp.CallToolRequest, input helpInput) (*mcp.CallToolResult, any, error) {
	catalog := helpCatalog
	if input.Category != "" {
		needle := strings.ToLower(input.Category)
		catalog = make(map[string][]helpCatalogEntry)
		for category, entries := range helpCatalog {
			if strings.Contains(strings.ToLower(category), needle) {
				catalog[category] = entries
			}
		}
		if len(catalog) == 0 {
			return jsonResult(map[string]any{
				"status":               "not_found",
				"message":              "No category matching '" + input.Category + "'.",
				"available_categories": sortedCatalogCategories(helpCatalog),
			}), nil, nil
		}
	}
	total := 0
	for _, entries := range catalog {
		total += len(entries)
	}
	return jsonResult(map[string]any{
		"total_tools": total,
		"categories":  sortedCatalogCategories(catalog),
		"catalog":     catalog,
		"quick_start": []string{
			"1. sliver_status - verify connection",
			"2. sliver_sessions - list active implants",
			"3. sliver_session_info - inspect a session",
			"4. sliver_discovery or sliver_playbook_initial_recon - enumerate target",
			"5. sliver_state_summary - view engagement progress",
		},
	}), nil, nil
}

func (s *Service) registerCatalogTools() {
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_help", Description: "Return the categorized index of all 83 Sliver MCP tools."}, s.help)
}
