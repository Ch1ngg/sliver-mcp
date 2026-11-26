package mcpserver

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
)

func decodeNetworkRows(t *testing.T, text string) []map[string]any {
	t.Helper()
	var rows []map[string]any
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		t.Fatalf("decode rows: %v\n%s", err, text)
	}
	return rows
}

func TestNetworkProcessMapping(t *testing.T) {
	rpc := &filesystemRPC{psResult: &sliverpb.Ps{Processes: []*commonpb.Process{
		{Pid: 123, Ppid: 1, Executable: "/sbin/init", Owner: "root", Architecture: "amd64"},
		{Pid: 456, Ppid: 123, Executable: "worker", Owner: "alice", Architecture: "arm64"},
	}}}
	client, _ := connectFilesystemClient(t, rpc, "")
	result := callInventoryTool(t, client, "sliver_ps", map[string]any{"session_id": "s1"})
	if result.IsError || rpc.psReq.Request.SessionID != "s1" {
		t.Fatalf("ps result/request = %q / %#v", resultText(t, result), rpc.psReq)
	}
	rows := decodeNetworkRows(t, resultText(t, result))
	if len(rows) != 2 || rows[0]["pid"] != float64(123) || rows[0]["ppid"] != float64(1) || rows[0]["executable"] != "/sbin/init" || rows[0]["owner"] != "root" || rows[0]["architecture"] != "amd64" || rows[1]["architecture"] != "arm64" {
		t.Fatalf("process rows = %#v", rows)
	}

	rpc.psResult = &sliverpb.Ps{Processes: []*commonpb.Process{}}
	result = callInventoryTool(t, client, "sliver_ps", map[string]any{"session_id": "s1"})
	if result.IsError || resultText(t, result) != "No processes returned." {
		t.Fatalf("empty ps = %q", resultText(t, result))
	}
}

func TestNetstatDefaultsExplicitFalseAndMapping(t *testing.T) {
	rpc := &filesystemRPC{netstatResult: &sliverpb.Netstat{Entries: []*sliverpb.SockTabEntry{{
		Protocol:   "tcp",
		LocalAddr:  &sliverpb.SockTabEntry_SockAddr{Ip: "127.0.0.1", Port: 8080},
		RemoteAddr: &sliverpb.SockTabEntry_SockAddr{Ip: "192.0.2.20", Port: 443},
		SkState:    "ESTABLISHED",
		Process:    &commonpb.Process{Pid: 777},
	}}}}
	client, _ := connectFilesystemClient(t, rpc, "")
	result := callInventoryTool(t, client, "sliver_netstat", map[string]any{"session_id": "s1"})
	if result.IsError {
		t.Fatalf("netstat: %s", resultText(t, result))
	}
	req := rpc.netstatReq
	if !req.TCP || !req.UDP || !req.Listening || !req.IP4 || !req.IP6 || req.Request.SessionID != "s1" {
		t.Fatalf("omitted netstat defaults = %#v", req)
	}
	rows := decodeNetworkRows(t, resultText(t, result))
	if len(rows) != 1 || rows[0]["protocol"] != "tcp" || rows[0]["local_address"] != "127.0.0.1:8080" || rows[0]["remote_address"] != "192.0.2.20:443" || rows[0]["state"] != "ESTABLISHED" || rows[0]["pid"] != float64(777) {
		t.Fatalf("netstat rows = %#v", rows)
	}

	result = callInventoryTool(t, client, "sliver_netstat", map[string]any{
		"session_id": "s1", "tcp": false, "udp": false, "listening": false,
	})
	if result.IsError {
		t.Fatalf("explicit false netstat: %s", resultText(t, result))
	}
	req = rpc.netstatReq
	if req.TCP || req.UDP || req.Listening || !req.IP4 || !req.IP6 {
		t.Fatalf("explicit false filters = %#v", req)
	}

	rpc.netstatResult = &sliverpb.Netstat{Entries: []*sliverpb.SockTabEntry{}}
	result = callInventoryTool(t, client, "sliver_netstat", map[string]any{"session_id": "s1"})
	if result.IsError || resultText(t, result) != "No network connections returned." {
		t.Fatalf("empty netstat = %q", resultText(t, result))
	}
}

func TestNetworkIfconfigMapping(t *testing.T) {
	rpc := &filesystemRPC{ifconfigResult: &sliverpb.Ifconfig{NetInterfaces: []*sliverpb.NetInterface{
		{Index: 1, Name: "lo", MAC: "00:00:00:00:00:00", IPAddresses: []string{"127.0.0.1/8", "::1/128"}},
		{Index: 2, Name: "eth0", MAC: "00:11:22:33:44:55", IPAddresses: []string{"192.0.2.10/24"}},
	}}}
	client, _ := connectFilesystemClient(t, rpc, "")
	result := callInventoryTool(t, client, "sliver_ifconfig", map[string]any{"session_id": "s1"})
	if result.IsError || rpc.ifconfigReq.Request.SessionID != "s1" {
		t.Fatalf("ifconfig result/request = %q / %#v", resultText(t, result), rpc.ifconfigReq)
	}
	rows := decodeNetworkRows(t, resultText(t, result))
	if len(rows) != 2 || rows[0]["index"] != float64(1) || rows[0]["name"] != "lo" || rows[0]["mac"] != "00:00:00:00:00:00" || rows[0]["mtu"] != float64(0) {
		t.Fatalf("ifconfig rows = %#v", rows)
	}
	addresses, ok := rows[0]["ip_addresses"].([]any)
	if !ok || len(addresses) != 2 || addresses[0] != "127.0.0.1/8" || addresses[1] != "::1/128" {
		t.Fatalf("ifconfig addresses = %#v", rows[0]["ip_addresses"])
	}

	rpc.ifconfigResult = &sliverpb.Ifconfig{NetInterfaces: []*sliverpb.NetInterface{}}
	result = callInventoryTool(t, client, "sliver_ifconfig", map[string]any{"session_id": "s1"})
	if result.IsError || resultText(t, result) != "No network interfaces returned." {
		t.Fatalf("empty ifconfig = %q", resultText(t, result))
	}
}

func TestNetworkRPCErrors(t *testing.T) {
	for _, tool := range []string{"sliver_ps", "sliver_netstat", "sliver_ifconfig"} {
		for _, failure := range []struct {
			name        string
			responseErr string
			rpcErr      error
			want        string
		}{{"embedded", "implant denied", nil, "implant denied"}, {"transport", "", errors.New("rpc unavailable"), "rpc unavailable"}} {
			t.Run(tool+"/"+failure.name, func(t *testing.T) {
				rpc := &filesystemRPC{responseErr: failure.responseErr, rpcErr: failure.rpcErr}
				client, _ := connectFilesystemClient(t, rpc, "")
				result := callInventoryTool(t, client, tool, map[string]any{"session_id": "s1"})
				if !result.IsError || resultText(t, result) != failure.want {
					t.Fatalf("error result = %#v %q", result, resultText(t, result))
				}
			})
		}
	}
}
