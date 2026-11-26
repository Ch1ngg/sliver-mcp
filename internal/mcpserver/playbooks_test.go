package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Ch1ngg/sliver-mcp/internal/state"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
)

type expectedPlaybookCommand struct {
	exe  string
	args []string
}

func playbookCommand(exe string, args ...string) expectedPlaybookCommand {
	if args == nil {
		args = []string{}
	}
	return expectedPlaybookCommand{exe: exe, args: args}
}

var initialReconCommands = []expectedPlaybookCommand{
	playbookCommand("whoami", "/all"),
	playbookCommand("hostname"),
	playbookCommand("systeminfo"),
	playbookCommand("ipconfig", "/all"),
	playbookCommand("netstat", "-ano"),
	playbookCommand("arp", "-a"),
	playbookCommand("net", "user"),
	playbookCommand("net", "localgroup", "Administrators"),
}

var privescCheckCommands = []expectedPlaybookCommand{
	playbookCommand("whoami", "/priv"),
	playbookCommand("whoami", "/groups"),
	playbookCommand("net", "localgroup", "Administrators"),
	playbookCommand("cmd.exe", "/c", "reg", "query", `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "/v", "EnableLUA"),
	playbookCommand("cmd.exe", "/c", "reg", "query", `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "/v", "ConsentPromptBehaviorAdmin"),
	playbookCommand("cmd.exe", "/c", "wmic", "service", "get", "name,displayname,pathname,startmode", "2>nul", "|", "findstr", "/i", "/v", `C:\Windows\\`, "|", "findstr", "/i", "/v", `"`),
	playbookCommand("cmd.exe", "/c", "reg", "query", `HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer`, "/v", "AlwaysInstallElevated", "2>nul"),
	playbookCommand("cmd.exe", "/c", "reg", "query", `HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer`, "/v", "AlwaysInstallElevated", "2>nul"),
	playbookCommand("schtasks", "/query", "/fo", "LIST", "/v"),
	playbookCommand("cmd.exe", "/c", "reg", "query", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "/v", "DefaultPassword", "2>nul"),
}

var credentialHarvestCommands = []expectedPlaybookCommand{
	playbookCommand("cmdkey", "/list"),
	playbookCommand("cmd.exe", "/c", "vaultcmd", "/listcreds:Windows Credentials", "/all", "2>nul"),
	playbookCommand("cmd.exe", "/c", "netsh", "wlan", "show", "profiles", "2>nul"),
	playbookCommand("cmd.exe", "/c", "dir", `C:\Windows\Repair\SAM`, `C:\Windows\System32\config\RegBack\SAM`, "2>nul"),
	playbookCommand("cmd.exe", "/c", "reg", "query", `HKLM\SECURITY\Policy\Secrets`, "2>nul"),
	playbookCommand("cmd.exe", "/c", "dir", "/a", "/s", `%APPDATA%\Microsoft\Credentials\`, "2>nul"),
	playbookCommand("cmd.exe", "/c", "dir", `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Login Data`, "2>nul"),
	playbookCommand("cmd.exe", "/c", "dir", `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Login Data`, "2>nul"),
	playbookCommand("cmd.exe", "/c", "dir", `%APPDATA%\Mozilla\Firefox\Profiles\*\logins.json`, "2>nul"),
}

var persistenceCheckCommands = []expectedPlaybookCommand{
	playbookCommand("cmd.exe", "/c", "reg", "query", `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, "2>nul"),
	playbookCommand("cmd.exe", "/c", "reg", "query", `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, "2>nul"),
	playbookCommand("cmd.exe", "/c", "reg", "query", `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`, "2>nul"),
	playbookCommand("cmd.exe", "/c", "reg", "query", `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`, "2>nul"),
	playbookCommand("cmd.exe", "/c", "dir", `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\`, "2>nul"),
	playbookCommand("cmd.exe", "/c", "dir", `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\`, "2>nul"),
	playbookCommand("schtasks", "/query", "/fo", "LIST"),
	playbookCommand("cmd.exe", "/c", "sc", "query", "state=", "all", "2>nul", "|", "findstr", "/i", "SERVICE_NAME DISPLAY_NAME STATE"),
	playbookCommand("cmd.exe", "/c", "wmic", `/namespace:\\root\subscription`, "path", "__EventConsumer", "get", "Name,CommandLineTemplate", "2>nul"),
	playbookCommand("cmd.exe", "/c", "reg", "query", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`, "2>nul"),
	playbookCommand("cmd.exe", "/c", "reg", "query", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "/v", "Shell", "2>nul"),
}

func TestPlaybookExactCommandOrderAndStaticWindowsArgv(t *testing.T) {
	tests := []struct {
		tool     string
		commands []expectedPlaybookCommand
		wantPs   int
	}{
		{tool: "sliver_playbook_initial_recon", commands: initialReconCommands, wantPs: 1},
		{tool: "sliver_playbook_privesc_check", commands: privescCheckCommands},
		{tool: "sliver_playbook_cred_harvest", commands: credentialHarvestCommands},
		{tool: "sliver_playbook_persist_check", commands: persistenceCheckCommands},
	}
	for _, test := range tests {
		t.Run(test.tool, func(t *testing.T) {
			rpc := &workflowRPC{}
			client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
			result := callInventoryTool(t, client, test.tool, map[string]any{"session_id": "session-1"})
			if result.IsError {
				t.Fatalf("playbook failed: %s", resultText(t, result))
			}
			if len(rpc.executeReqs) != len(test.commands) {
				t.Fatalf("execute calls = %d, want %d", len(rpc.executeReqs), len(test.commands))
			}
			for i, expected := range test.commands {
				req := rpc.executeReqs[i]
				if req.Path != expected.exe || !reflect.DeepEqual(req.Args, expected.args) || !req.Output || req.Request.SessionID != "session-1" {
					t.Errorf("call %d = %q %#v output=%v session=%q; want %q %#v", i, req.Path, req.Args, req.Output, req.Request.SessionID, expected.exe, expected.args)
				}
			}
			if len(rpc.psReqs) != test.wantPs {
				t.Fatalf("Ps calls = %d, want %d", len(rpc.psReqs), test.wantPs)
			}
			for _, req := range rpc.psReqs {
				if req.Request.SessionID != "session-1" {
					t.Errorf("Ps session = %q", req.Request.SessionID)
				}
			}
		})
	}
}

func TestInitialReconRequiredFailuresStopBeforeLaterSteps(t *testing.T) {
	tests := []struct {
		name       string
		failAt     int
		response   *sliverpb.Execute
		transport  error
		wantErr    string
		wantOutput string
	}{
		{name: "transport", failAt: 0, transport: errors.New("transport unavailable"), wantErr: "transport unavailable"},
		{name: "embedded", failAt: 1, response: &sliverpb.Execute{Response: &commonpb.Response{Err: "session disappeared"}}, wantErr: "session disappeared"},
		{name: "status", failAt: 2, response: &sliverpb.Execute{Status: 2, Stdout: []byte("partial stdout"), Stderr: []byte("command failed"), Response: &commonpb.Response{}}, wantErr: "status 2", wantOutput: "command failed"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rpc := &workflowRPC{}
			rpc.executeFunc = func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
				if len(rpc.executeReqs)-1 == test.failAt {
					return test.response, test.transport
				}
				return &sliverpb.Execute{Stdout: []byte("ok"), Response: &commonpb.Response{}}, nil
			}
			client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
			result := callInventoryTool(t, client, "sliver_playbook_initial_recon", map[string]any{"session_id": "session-1"})
			if !result.IsError || !strings.Contains(resultText(t, result), test.wantErr) || !strings.Contains(resultText(t, result), test.wantOutput) {
				t.Fatalf("required failure result = %#v %s", result, resultText(t, result))
			}
			if len(rpc.executeReqs) != test.failAt+1 {
				t.Fatalf("execute calls = %d, want stop after %d", len(rpc.executeReqs), test.failAt+1)
			}
		})
	}
}

func TestOptionalUnsupportedCommandIsReportedAndLaterStepsRun(t *testing.T) {
	rpc := &workflowRPC{}
	rpc.executeFunc = func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
		if len(rpc.executeReqs)-1 == 5 {
			return &sliverpb.Execute{Status: 1, Stderr: []byte("'wmic' is not recognized"), Response: &commonpb.Response{}}, nil
		}
		return &sliverpb.Execute{Stdout: []byte("ok"), Response: &commonpb.Response{}}, nil
	}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_playbook_privesc_check", map[string]any{"session_id": "session-1"}))
	if len(rpc.executeReqs) != len(privescCheckCommands) {
		t.Fatalf("execute calls = %d, want all %d", len(rpc.executeReqs), len(privescCheckCommands))
	}
	sections := output["sections"].(map[string]any)
	if !strings.Contains(sections["unquoted_services"].(string), "wmic") || sections["auto_logon"] != "ok" {
		t.Fatalf("optional step sections = %#v", sections)
	}
	errorsValue := output["errors"].([]any)
	found := false
	for _, raw := range errorsValue {
		failure := raw.(map[string]any)
		found = found || (failure["step"] == "unquoted_services" && strings.Contains(failure["error"].(string), "wmic"))
	}
	if !found {
		t.Fatalf("step errors = %#v", errorsValue)
	}
	summary := output["summary"].(map[string]any)
	if summary["unquoted_service_count"] != float64(0) {
		t.Fatalf("failed wmic command manufactured a finding: %#v", summary)
	}
}

func TestInitialReconProcessSampleOPSECDetectionAndState(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	rpc := &workflowRPC{
		executeFunc: discoveryFixture,
		psResult: &sliverpb.Ps{Processes: []*commonpb.Process{
			{Pid: 410, Executable: "CSFalconService.exe", Owner: `NT AUTHORITY\SYSTEM`},
			{Pid: 912, Executable: "notepad.exe", Owner: `CORP\alice`},
		}, Response: &commonpb.Response{}},
	}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, store)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_playbook_initial_recon", map[string]any{"session_id": "session-1"}))
	summary := output["summary"].(map[string]any)
	if summary["hostname"] != "HOST01" || summary["process_count"] != float64(2) || summary["edr_detected"] != true {
		t.Fatalf("initial recon summary = %#v", summary)
	}
	if products := summary["edr_products"].([]any); !reflect.DeepEqual(products, []any{"CrowdStrike Falcon"}) {
		t.Fatalf("EDR products = %#v", products)
	}
	sections := output["sections"].(map[string]any)
	processSample := sections["processes_sample"].(string)
	if !strings.HasPrefix(processSample, "(2 total)\n") || !strings.Contains(processSample, "PID=410 CSFalconService.exe") || !strings.Contains(sections["opsec_warning"].(string), "CrowdStrike Falcon") {
		t.Fatalf("process/OPSEC sections = %#v", sections)
	}
	stateResult := output["state_db"].(map[string]any)
	if stateResult["error"] != nil || stateResult["access_log_id"].(float64) == 0 {
		t.Fatalf("state_db = %#v", stateResult)
	}
	targets, err := store.ListTargets(context.Background())
	if err != nil || len(targets) != 1 || targets[0].Hostname != "HOST01" || targets[0].AccessLevel != "admin" {
		t.Fatalf("targets = %#v, %v", targets, err)
	}
	access, err := store.ListAccess(context.Background())
	if err != nil || len(access) != 1 || access[0].Method != "initial_recon" {
		t.Fatalf("access log = %#v, %v", access, err)
	}
}

func TestInitialReconOPSECFailureIsNotDetection(t *testing.T) {
	tests := []struct {
		name    string
		rpc     *workflowRPC
		wantErr string
	}{
		{name: "transport", rpc: &workflowRPC{psErr: errors.New("process RPC unavailable")}, wantErr: "process RPC unavailable"},
		{name: "nil response", rpc: &workflowRPC{psNilResponse: true}, wantErr: "ps returned no response"},
		{name: "embedded response", rpc: &workflowRPC{psResult: &sliverpb.Ps{Response: &commonpb.Response{Err: "ps denied"}}}, wantErr: "ps denied"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			test.rpc.executeFunc = discoveryFixture
			client := connectInventoryClient(t, &inventoryBackend{rpc: test.rpc}, nil)
			output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_playbook_initial_recon", map[string]any{"session_id": "session-1"}))
			summary := output["summary"].(map[string]any)
			if summary["edr_detected"] != false || len(summary["edr_products"].([]any)) != 0 || !strings.Contains(summary["opsec_error"].(string), test.wantErr) {
				t.Fatalf("OPSEC failure was hidden or treated as detection: %#v", summary)
			}
			sections := output["sections"].(map[string]any)
			if !strings.Contains(sections["processes_sample"].(string), test.wantErr) {
				t.Fatalf("process error section = %#v", sections["processes_sample"])
			}
			if _, exists := sections["opsec_warning"]; exists {
				t.Fatalf("OPSEC failure manufactured a detection warning: %#v", sections)
			}
			if len(test.rpc.psReqs) != 1 || test.rpc.psReqs[0].Request.SessionID != "session-1" {
				t.Fatalf("Ps requests = %#v", test.rpc.psReqs)
			}
		})
	}
}

func TestInitialReconStateDatabaseFailureIsVisible(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	rpc := &workflowRPC{executeFunc: discoveryFixture}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, store)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_playbook_initial_recon", map[string]any{"session_id": "session-1"}))
	stateResult := output["state_db"].(map[string]any)
	if !strings.Contains(fmt.Sprint(stateResult["error"]), "closed") {
		t.Fatalf("closed state DB error was hidden: %#v", stateResult)
	}
}

func TestInitialReconStateNilAndEmptyHostname(t *testing.T) {
	t.Run("nil state is visible", func(t *testing.T) {
		rpc := &workflowRPC{executeFunc: discoveryFixture}
		client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
		output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_playbook_initial_recon", map[string]any{"session_id": "session-1"}))
		stateResult := output["state_db"].(map[string]any)
		if !strings.Contains(fmt.Sprint(stateResult["error"]), "not configured") {
			t.Fatalf("nil state DB error was hidden: %#v", stateResult)
		}
	})
	t.Run("empty hostname skips state", func(t *testing.T) {
		store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		rpc := &workflowRPC{}
		rpc.executeFunc = func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
			if req.Path == "hostname" || req.Path == "systeminfo" {
				return &sliverpb.Execute{Response: &commonpb.Response{}}, nil
			}
			return discoveryFixture(req)
		}
		client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, store)
		output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_playbook_initial_recon", map[string]any{"session_id": "session-1"}))
		stateResult := output["state_db"].(map[string]any)
		if stateResult["skipped"] != true || stateResult["reason"] != "no hostname in summary" || stateResult["error"] != nil {
			t.Fatalf("empty hostname state result = %#v", stateResult)
		}
		targets, err := store.ListTargets(context.Background())
		if err != nil || len(targets) != 0 {
			t.Fatalf("empty hostname created targets: %#v, %v", targets, err)
		}
	})
}

func TestPrivescAdminRequiresEnabledAdministratorsGroup(t *testing.T) {
	tests := []struct {
		name   string
		groups string
		want   bool
	}{
		{
			name:   "UAC split token deny only",
			groups: `BUILTIN\Administrators Alias S-1-5-32-544 Group used for deny only`,
			want:   false,
		},
		{
			name:   "disabled administrators group",
			groups: `BUILTIN\Administrators Alias S-1-5-32-544 Disabled group`,
			want:   false,
		},
		{
			name:   "deny only wins even with enabled text",
			groups: `BUILTIN\Administrators Alias S-1-5-32-544 Enabled by default, Group used for deny only`,
			want:   false,
		},
		{
			name:   "enabled administrators group",
			groups: `BUILTIN\Administrators Alias S-1-5-32-544 Enabled by default, Enabled group`,
			want:   true,
		},
		{
			name:   "enabled local administrators group without SID",
			groups: `Administrators Alias Enabled group`,
			want:   true,
		},
		{
			name:   "unrelated administrator text",
			groups: `CORP\Administrator Report Readers Alias S-1-5-21-1000 Enabled group`,
			want:   false,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			summary := summarizePrivesc(map[string]string{"groups": test.groups})
			if summary.IsAdmin != test.want {
				t.Fatalf("is_admin = %v, want %v; groups=%q", summary.IsAdmin, test.want, test.groups)
			}
		})
	}
}

func TestCredentialSummaryRequiresWindowsFileRecords(t *testing.T) {
	sections := map[string]string{
		"sam_backup_check": "Volume in drive C is SAM\n01/02/2024 10:00 AM <DIR> SAM\nFile Not Found C:\\Windows\\Repair\\SAM\nSAM",
		"chrome_logins":    "01/02/2024 10:00 AM <DIR> Login Data\nLogin Data",
		"edge_logins":      "Directory of C:\\Users\\alice\\AppData\\Login Data\n1 File(s) 100 bytes",
		"firefox_profiles": "01/02/2024 10:00 AM <DIR> logins.json\n0 File(s) 0 bytes",
	}
	summary := summarizeCredentialHarvest(sections)
	if summary.SAMBackupPresent || summary.BrowserStores.Chrome || summary.BrowserStores.Edge || summary.BrowserStores.Firefox || len(summary.ActionableFindings) != 0 {
		t.Fatalf("non-file output manufactured credential findings: %#v", summary)
	}
}

func TestUnquotedServiceSummaryRequiresWhitespaceInsidePath(t *testing.T) {
	tests := []struct {
		name string
		line string
		want int
	}{
		{name: "path without spaces", line: `Service C:\Windows\foo.exe Auto`, want: 0},
		{name: "unquoted path with spaces", line: `Service C:\Program Files\Foo\foo.exe Auto`, want: 1},
		{name: "quoted path with spaces", line: `Service "C:\Program Files\Foo\foo.exe" Auto`, want: 0},
		{name: "header", line: "DisplayName Name PathName StartMode", want: 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := countUnquotedServices(test.line); got != test.want {
				t.Fatalf("countUnquotedServices(%q) = %d, want %d", test.line, got, test.want)
			}
		})
	}
}

func TestPlaybookSummariesRetainPositiveEvidence(t *testing.T) {
	t.Run("privesc", func(t *testing.T) {
		summary := summarizePrivesc(map[string]string{
			"current_user":                 "SeImpersonatePrivilege Enabled\nSeAssignPrimaryTokenPrivilege Enabled",
			"groups":                       "BUILTIN\\Administrators S-1-5-32-544 Enabled group",
			"uac_status":                   "EnableLUA REG_DWORD 0x1",
			"always_install_elevated_hklm": "AlwaysInstallElevated REG_DWORD 0x1",
			"always_install_elevated_hkcu": "AlwaysInstallElevated REG_DWORD 0x1",
			"unquoted_services":            `Service C:\Program Files\Foo\foo.exe Auto`,
		})
		if !summary.IsAdmin || !summary.UACEnabled || !summary.AlwaysInstallElevated || summary.UnquotedServiceCount != 1 || len(summary.PotentialVectors) != 4 {
			t.Fatalf("positive privesc evidence lost: %#v", summary)
		}
	})
	t.Run("credentials", func(t *testing.T) {
		summary := summarizeCredentialHarvest(map[string]string{
			"cmdkey_list":      "Target: one\nTarget: two",
			"wifi_profiles":    "All User Profile : wifi-one\nAll User Profile : wifi-two",
			"sam_backup_check": "01/02/2024 10:00 AM 65536 SAM",
			"chrome_logins":    "01/02/2024 10:00 AM 100 Login Data",
			"edge_logins":      "01/02/2024 10:00 AM 100 Login Data",
			"firefox_profiles": "01/02/2024 10:00 AM 100 logins.json",
		})
		if summary.StoredCredentials != 2 || summary.WiFiProfiles != 2 || !summary.SAMBackupPresent || !summary.BrowserStores.Chrome || !summary.BrowserStores.Edge || !summary.BrowserStores.Firefox || len(summary.ActionableFindings) != 4 {
			t.Fatalf("positive credential evidence lost: %#v", summary)
		}
	})
	t.Run("persistence", func(t *testing.T) {
		summary := summarizePersistence(map[string]string{
			"run_keys_hklm":       "One REG_SZ C:\\one.exe",
			"run_keys_hkcu":       "Two REG_SZ C:\\two.exe",
			"startup_folder_user": "01/02/2024 10:00 AM 100 startup.bat",
			"wmi_subscriptions":   "Name CommandLineTemplate\nConsumerA powershell.exe -f payload",
		})
		if summary.RunKeySectionsWithData != 2 || !summary.StartupFolderEntries || summary.WMISubscriptions != 1 || len(summary.ExistingPersistenceIndicators) != 3 {
			t.Fatalf("positive persistence evidence lost: %#v", summary)
		}
	})
}

func TestPlaybookSummariesDoNotManufactureFindingsFromErrorsOrNegativeOutput(t *testing.T) {
	t.Run("privesc", func(t *testing.T) {
		rpc := &workflowRPC{}
		rpc.executeFunc = func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
			outputs := []string{
				"SeImpersonatePrivilege  Disabled", "ordinary user", "ok",
				"EnableLUA REG_DWORD 0x0", "ConsentPromptBehaviorAdmin REG_DWORD 0x5",
				"DisplayName  Name  PathName  StartMode", "AlwaysInstallElevated REG_DWORD 0x1",
				"AlwaysInstallElevated REG_DWORD 0x0", "no tasks", "File Not Found",
			}
			index := len(rpc.executeReqs) - 1
			return &sliverpb.Execute{Stdout: []byte(outputs[index]), Response: &commonpb.Response{}}, nil
		}
		client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
		output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_playbook_privesc_check", map[string]any{"session_id": "s"}))
		summary := output["summary"].(map[string]any)
		if summary["uac_enabled"] != false || summary["always_install_elevated"] != false || summary["unquoted_service_count"] != float64(0) || len(summary["potential_vectors"].([]any)) != 0 {
			t.Fatalf("false privesc findings = %#v", summary)
		}
	})
	t.Run("credentials", func(t *testing.T) {
		rpc := &workflowRPC{}
		rpc.executeFunc = func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
			output := "No entries."
			switch len(rpc.executeReqs) - 1 {
			case 3:
				output = `File Not Found C:\Windows\Repair\SAM`
			case 6, 7:
				output = `File Not Found C:\Users\alice\AppData\Login Data`
			case 8:
				output = `File Not Found C:\Users\alice\AppData\logins.json`
			}
			return &sliverpb.Execute{Stdout: []byte(output), Response: &commonpb.Response{}}, nil
		}
		client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
		output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_playbook_cred_harvest", map[string]any{"session_id": "s"}))
		summary := output["summary"].(map[string]any)
		browsers := summary["browser_stores"].(map[string]any)
		if summary["sam_backup_present"] != false || browsers["chrome"] != false || browsers["edge"] != false || browsers["firefox"] != false || len(summary["actionable_findings"].([]any)) != 0 {
			t.Fatalf("false credential findings = %#v", summary)
		}
	})
	t.Run("persistence", func(t *testing.T) {
		rpc := &workflowRPC{}
		rpc.executeFunc = func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
			index := len(rpc.executeReqs) - 1
			output := "ok"
			switch {
			case index < 4:
				output = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
			case index == 4 || index == 5:
				output = " Volume in drive C\n Directory of C:\\Startup\n<DIR> .\n<DIR> .."
			case index == 8:
				output = "Name  CommandLineTemplate\nNo Instance(s) Available."
			}
			return &sliverpb.Execute{Stdout: []byte(output), Response: &commonpb.Response{}}, nil
		}
		client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
		output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_playbook_persist_check", map[string]any{"session_id": "s"}))
		summary := output["summary"].(map[string]any)
		if summary["run_key_sections_with_data"] != float64(0) || summary["startup_folder_entries"] != false || summary["wmi_subscriptions"] != float64(0) || len(summary["existing_persistence_indicators"].([]any)) != 0 {
			t.Fatalf("false persistence findings = %#v", summary)
		}
	})
}
