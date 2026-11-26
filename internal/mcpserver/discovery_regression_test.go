package mcpserver

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Ch1ngg/sliver-mcp/internal/state"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
)

func TestWorkflowExecuteStatusIsFailure(t *testing.T) {
	t.Run("discovery records status stdout and stderr", func(t *testing.T) {
		rpc := &workflowRPC{executeFunc: func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
			if req.Path == "arp" {
				return &sliverpb.Execute{Status: 1, Stdout: []byte("query stdout"), Stderr: []byte("Access is denied."), Response: &commonpb.Response{}}, nil
			}
			return discoveryFixture(req)
		}}
		client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
		output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_discovery", map[string]any{"session_id": "s1"}))
		commandErrors, ok := output["errors"].(map[string]any)
		if !ok {
			t.Fatalf("nonzero discovery command was treated as success: %#v", output)
		}
		errorText := commandErrors["ARP Table"].(string)
		for _, want := range []string{"status 1", "query stdout", "Access is denied."} {
			if !strings.Contains(errorText, want) {
				t.Errorf("discovery error %q missing %q", errorText, want)
			}
		}
		assertDiscoverySequence(t, rpc.executeReqs, "s1")
	})

	t.Run("IPC delete status is visible", func(t *testing.T) {
		rpc := &workflowRPC{executeFunc: func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
			if len(req.Args) > 0 && req.Args[len(req.Args)-1] == "/delete" {
				return &sliverpb.Execute{Status: 1, Stdout: []byte("delete stdout"), Stderr: []byte("Access is denied."), Response: &commonpb.Response{}}, nil
			}
			return &sliverpb.Execute{Stdout: []byte("False"), Response: &commonpb.Response{}}, nil
		}}
		client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
		output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_lateral_check", map[string]any{"session_id": "s1", "target_ip": "192.0.2.5"}))
		errorText, ok := output["ipc_cleanup_error"].(string)
		if !ok {
			t.Fatalf("nonzero IPC delete was treated as success: %#v", output)
		}
		for _, want := range []string{"status 1", "delete stdout", "Access is denied."} {
			if !strings.Contains(errorText, want) {
				t.Errorf("IPC cleanup error %q missing %q", errorText, want)
			}
		}
	})

	t.Run("schtasks status cannot be clean", func(t *testing.T) {
		rpc := &workflowRPC{executeFunc: func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
			if req.Path == "schtasks" {
				return &sliverpb.Execute{Status: 1, Stdout: []byte("query stdout"), Stderr: []byte("Access is denied."), Response: &commonpb.Response{}}, nil
			}
			return &sliverpb.Execute{Response: &commonpb.Response{}}, nil
		}}
		client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
		output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_cleanup_target", map[string]any{"session_id": "s1"}))
		check := output["scheduled_task_check"].(string)
		if check == "clean" {
			t.Fatalf("failed schtasks query reported clean: %#v", output)
		}
		for _, want := range []string{"status 1", "query stdout", "Access is denied."} {
			if !strings.Contains(check, want) {
				t.Errorf("scheduled task error %q missing %q", check, want)
			}
		}
	})
}

func TestWhoamiPlainSingleLineFallbackOnly(t *testing.T) {
	username, domain, _ := parseWhoami("CORP\\alice\n")
	if username != "alice" || domain != "CORP" {
		t.Fatalf("plain whoami = %q %q", username, domain)
	}
	username, domain, _ = parseWhoami("not a structured header\nsecond line\n")
	if username != "" || domain != "" {
		t.Fatalf("multiline unstructured whoami used first-line fallback: %q %q", username, domain)
	}
}

func TestEvidenceMetadataFallbackLogsAccessAndFindingWhenDiscoveryFails(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	const sessionID = "metadata-session"
	rpc := &workflowRPC{
		sessions: &clientpb.Sessions{Sessions: []*clientpb.Session{{
			ID: sessionID, Hostname: "METADATA-HOST", Username: `CORP\Administrator`, OS: "windows", Arch: "amd64", RemoteAddress: "192.0.2.50:443",
		}}},
		executeFunc: func(*sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
			return nil, errors.New("session command channel unavailable")
		},
	}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, store)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_collect_evidence", map[string]any{"session_id": sessionID}))
	if len(rpc.executeReqs) != 12 {
		t.Fatalf("discovery calls = %d", len(rpc.executeReqs))
	}
	summary := output["summary"].(map[string]any)
	if summary["hostname"] != "METADATA-HOST" || summary["username"] != `CORP\Administrator` || summary["access_level"] != "admin" {
		t.Fatalf("metadata fallback summary = %#v", summary)
	}
	actions := output["state_db"].(map[string]any)
	if actions["error"] != nil || actions["access_log_id"] == nil || actions["evidence_finding_id"] == nil {
		t.Fatalf("metadata fallback state actions = %#v", actions)
	}
	exported, err := store.Export(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(exported.Targets) != 1 || exported.Targets[0].Hostname != "METADATA-HOST" || len(exported.AccessLog) != 1 || exported.AccessLog[0].Method != "sliver_collect_evidence" || len(exported.Findings) != 2 {
		t.Fatalf("metadata fallback state = targets %#v access %#v findings %#v", exported.Targets, exported.AccessLog, exported.Findings)
	}
	if exported.Findings[1].Title != "Evidence collected on METADATA-HOST" {
		t.Fatalf("metadata fallback findings = %#v", exported.Findings)
	}
	discoveryPath := filepath.Join(output["evidence_dir"].(string), "discovery.json")
	data, err := os.ReadFile(discoveryPath)
	if err != nil || !strings.Contains(string(data), `"hostname": "METADATA-HOST"`) || !strings.Contains(string(data), "session command channel unavailable") {
		t.Fatalf("fallback discovery evidence = %s, %v", data, err)
	}
}

func TestLateralCheckIPv6UNCAndOriginalProbeAddresses(t *testing.T) {
	rpc := &workflowRPC{}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	_ = decodeInventoryResult(t, callInventoryTool(t, client, "sliver_lateral_check", map[string]any{"session_id": "s1", "target_ip": "2001:db8::1"}))
	const uncHost = "2001-db8--1.ipv6-literal.net"
	expected := []struct {
		exe  string
		args []string
	}{
		{"ping", []string{"-n", "2", "2001:db8::1"}},
		{"net", []string{"view", `\\` + uncHost}},
		{"cmd.exe", []string{"/c", `dir \\` + uncHost + `\C$`}},
		{"net", []string{"use", `\\` + uncHost + `\IPC$`}},
		{"powershell.exe", []string{"-Command", "(Test-NetConnection -ComputerName 2001:db8::1 -Port 3389 -WarningAction SilentlyContinue).TcpTestSucceeded"}},
		{"powershell.exe", []string{"-Command", "(Test-NetConnection -ComputerName 2001:db8::1 -Port 445 -WarningAction SilentlyContinue).TcpTestSucceeded"}},
		{"powershell.exe", []string{"-Command", "(Test-NetConnection -ComputerName 2001:db8::1 -Port 5985 -WarningAction SilentlyContinue).TcpTestSucceeded"}},
		{"net", []string{"use", `\\` + uncHost + `\IPC$`, "/delete"}},
	}
	if len(rpc.executeReqs) != len(expected) {
		t.Fatalf("IPv6 lateral calls = %d", len(rpc.executeReqs))
	}
	for i, want := range expected {
		got := rpc.executeReqs[i]
		if got.Path != want.exe || !reflect.DeepEqual(got.Args, want.args) {
			t.Errorf("IPv6 call %d = %q %#v, want %q %#v", i, got.Path, got.Args, want.exe, want.args)
		}
	}
}

func TestLateralCheckPingFailureOutputIsNotReachable(t *testing.T) {
	for _, output := range []string{
		"Reply from 192.0.2.1: Destination host unreachable.",
		"Request timed out.\r\nRequest timed out.",
		"Ping request could not find host 192.0.2.5. Please check the name and try again.",
		"General failure.",
	} {
		t.Run(output, func(t *testing.T) {
			rpc := &workflowRPC{executeFunc: func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
				if req.Path == "ping" {
					return &sliverpb.Execute{Stdout: []byte(output), Response: &commonpb.Response{}}, nil
				}
				return &sliverpb.Execute{Stdout: []byte("False"), Response: &commonpb.Response{}}, nil
			}}
			client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
			result := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_lateral_check", map[string]any{"session_id": "s1", "target_ip": "192.0.2.5"}))
			if result["summary"].(map[string]any)["reachable"] != false {
				t.Fatalf("ping failure %q was reachable: %#v", output, result["summary"])
			}
		})
	}
}
