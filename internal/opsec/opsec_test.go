package opsec

import (
	"os"
	"strings"
	"testing"
)

func TestModeDefaultsAndEvaluateWarnBlockSilent(t *testing.T) {
	t.Setenv("SLIVER_OPSEC_MODE", "")
	if got := Mode(); got != "warn" {
		t.Fatalf("default mode = %q", got)
	}
	processes := []string{"csfalconservice.exe"}
	for _, test := range []struct {
		mode    string
		blocked bool
		warned  bool
	}{{"warn", false, true}, {"block", true, true}, {"silent", false, false}} {
		result := Evaluate("sliver_get_system", processes, test.mode)
		if result.Blocked != test.blocked || (result.Warning != "") != test.warned {
			t.Fatalf("%s result = %#v", test.mode, result)
		}
		if test.warned && (!strings.Contains(result.Warning, "CrowdStrike Falcon") || !strings.Contains(result.Warning, "CSFalconService.exe")) {
			t.Fatalf("warning = %q", result.Warning)
		}
	}
}

func TestEvaluateMatchesOnlyHighRiskToolsAndExactProcessNames(t *testing.T) {
	if result := Evaluate("sliver_execute", []string{"MsMpEng.exe"}, "block"); result.Warning != "" || result.Blocked {
		t.Fatalf("ordinary execute checked: %#v", result)
	}
	if result := Evaluate("sliver_migrate", []string{"not-csfalconservice.exe"}, "block"); result.Warning != "" || result.Blocked {
		t.Fatalf("substring false positive: %#v", result)
	}
	for _, tool := range []string{"sliver_execute_assembly", "sliver_execute_shellcode", "sliver_sideload", "sliver_get_system", "sliver_process_dump", "sliver_migrate", "sliver_make_token", "sliver_registry_write", "sliver_registry_create_key", "sliver_start_service"} {
		if !HighRisk(tool) {
			t.Errorf("%s not high risk", tool)
		}
	}
	if HighRisk("sliver_execute") {
		t.Error("sliver_execute must not be high risk")
	}
}

func TestEmbeddedConfigLoaded(t *testing.T) {
	if len(Signatures()) == 0 {
		t.Fatal("embedded EDR signatures are empty")
	}
	if _, ok := Signatures()["Microsoft Defender ATP"]; !ok {
		t.Fatal("Defender signatures missing")
	}
	if os.Getenv("SLIVER_OPSEC_MODE") != "" {
		t.Fatal("test unexpectedly inherited OPSEC mode")
	}
}
