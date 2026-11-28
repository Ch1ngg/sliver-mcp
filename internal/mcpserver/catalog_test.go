package mcpserver

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func expected83ToolNames() []string {
	return []string{
		"sliver_status", "sliver_reconnect", "sliver_help", "sliver_jobs",
		"sliver_start_https_listener", "sliver_start_http_listener", "sliver_start_dns_listener",
		"sliver_stop_job", "sliver_operators",
		"sliver_sessions", "sliver_session_info", "sliver_beacons", "sliver_kill_session",
		"sliver_kill_beacon", "sliver_rename_session", "sliver_rename_beacon",
		"sliver_generate", "sliver_regenerate_implant", "sliver_implant_builds",
		"sliver_execute", "sliver_execute_assembly", "sliver_execute_shellcode", "sliver_sideload", "sliver_execute_bof",
		"sliver_get_system", "sliver_make_token", "sliver_run_as", "sliver_impersonate",
		"sliver_revert_to_self", "sliver_migrate", "sliver_terminate_process", "sliver_process_dump",
		"sliver_ls", "sliver_cd", "sliver_pwd", "sliver_upload", "sliver_download",
		"sliver_rm", "sliver_mkdir", "sliver_screenshot",
		"sliver_ps", "sliver_netstat", "sliver_ifconfig",
		"sliver_registry_read", "sliver_registry_write", "sliver_registry_create_key",
		"sliver_start_service", "sliver_stop_service", "sliver_remove_service",
		"sliver_get_env", "sliver_set_env",
		"sliver_encrypt_shellcode", "sliver_build_loaders", "sliver_evasion_pipeline", "sliver_preflight_defender",
		"sliver_discovery", "sliver_lateral_check", "sliver_collect_evidence", "sliver_opsec_check",
		"sliver_socks_start", "sliver_socks_stop", "sliver_portfwd_add", "sliver_portfwd_list", "sliver_portfwd_rm",
		"sliver_state_add_target", "sliver_state_targets", "sliver_state_auto_discover",
		"sliver_state_add_cred", "sliver_state_creds", "sliver_state_add_finding",
		"sliver_state_findings", "sliver_state_log_access", "sliver_state_summary",
		"sliver_state_export", "sliver_state_add_pivot",
		"sliver_cleanup_target", "sliver_full_cleanup",
		"sliver_website_add", "sliver_websites",
		"sliver_playbook_initial_recon", "sliver_playbook_privesc_check",
		"sliver_playbook_cred_harvest", "sliver_playbook_persist_check",
	}
}

func TestHelpCatalogContainsExactlyTheRegistered83Tools(t *testing.T) {
	client := connectInventoryClient(t, &inventoryBackend{rpc: &inventoryRPC{}}, nil)
	listed, err := client.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	listedNames := make([]string, 0, len(listed.Tools))
	seen := make(map[string]bool, len(listed.Tools))
	for _, tool := range listed.Tools {
		if seen[tool.Name] {
			t.Errorf("duplicate SDK tool registration: %s", tool.Name)
		}
		seen[tool.Name] = true
		listedNames = append(listedNames, tool.Name)
	}
	wantNames := expected83ToolNames()
	if len(wantNames) != 83 {
		t.Fatalf("test catalog has %d names, want 83", len(wantNames))
	}
	if len(listedNames) != 83 {
		t.Fatalf("SDK tools/list returned %d tools: %v", len(listedNames), listedNames)
	}
	for _, name := range wantNames {
		if !seen[name] {
			t.Errorf("SDK tools/list missing %s", name)
		}
	}

	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_help", nil))
	if output["total_tools"] != float64(83) {
		t.Fatalf("help total_tools = %#v", output["total_tools"])
	}
	catalog := output["catalog"].(map[string]any)
	catalogNames := make([]string, 0, 83)
	for category, value := range catalog {
		entries := value.([]any)
		if len(entries) == 0 {
			t.Errorf("empty category %s", category)
		}
		for _, raw := range entries {
			entry := raw.(map[string]any)
			name := entry["tool"].(string)
			if strings.TrimSpace(entry["purpose"].(string)) == "" {
				t.Errorf("%s has no purpose", name)
			}
			catalogNames = append(catalogNames, name)
			if !seen[name] {
				t.Errorf("help catalog contains unregistered tool %s", name)
			}
		}
	}
	if len(catalogNames) != 83 {
		t.Fatalf("help catalog has %d entries", len(catalogNames))
	}
	sort.Strings(catalogNames)
	sortedWant := append([]string(nil), wantNames...)
	sort.Strings(sortedWant)
	if !reflect.DeepEqual(catalogNames, sortedWant) {
		t.Fatalf("help catalog names = %v, want %v", catalogNames, sortedWant)
	}
	categories := output["categories"].([]any)
	if len(categories) != len(catalog) || !sort.SliceIsSorted(categories, func(i, j int) bool {
		return categories[i].(string) < categories[j].(string)
	}) {
		t.Fatalf("categories are incomplete or unsorted: %#v", categories)
	}
}

func TestHelpCatalogCategoryFilterAndNotFound(t *testing.T) {
	client := connectInventoryClient(t, &inventoryBackend{rpc: &inventoryRPC{}}, nil)
	filtered := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_help", map[string]any{"category": "PlAy"}))
	if filtered["total_tools"] != float64(4) || !reflect.DeepEqual(filtered["categories"], []any{"playbooks"}) {
		t.Fatalf("filtered help = %#v", filtered)
	}
	catalog := filtered["catalog"].(map[string]any)
	if len(catalog) != 1 || len(catalog["playbooks"].([]any)) != 4 {
		t.Fatalf("filtered catalog = %#v", catalog)
	}
	missing := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_help", map[string]any{"category": "does-not-exist"}))
	if missing["status"] != "not_found" || !strings.Contains(missing["message"].(string), "does-not-exist") || len(missing["available_categories"].([]any)) != 14 {
		t.Fatalf("not-found help = %#v", missing)
	}
}
