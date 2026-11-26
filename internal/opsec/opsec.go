// Package opsec evaluates process inventories against the embedded EDR rules.
package opsec

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/Ch1ngg/sliver-mcp/assets"
)

type config struct {
	Signatures    map[string][]string `json:"edr_signatures"`
	HighRiskTools []string            `json:"high_risk_tools"`
}

// Result describes a preflight decision. Warning is present for both warn and
// block modes when one or more signatures match.
type Result struct {
	Warning string
	Blocked bool
}

var (
	loadOnce sync.Once
	loaded   config
	loadErr  error
)

func load() (config, error) {
	loadOnce.Do(func() { loadErr = json.Unmarshal(assets.EDRProcesses, &loaded) })
	return loaded, loadErr
}

// Signatures returns the embedded process signatures keyed by product.
func Signatures() map[string][]string {
	cfg, err := load()
	if err != nil {
		return nil
	}
	return cfg.Signatures
}

// Mode returns the configured preflight mode, defaulting to warn.
func Mode() string {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("SLIVER_OPSEC_MODE")))
	switch mode {
	case "block", "silent":
		return mode
	default:
		return "warn"
	}
}

// HighRisk reports whether the reference configuration requires a preflight.
func HighRisk(tool string) bool {
	cfg, err := load()
	if err != nil {
		return false
	}
	for _, candidate := range cfg.HighRiskTools {
		if candidate == tool {
			return true
		}
	}
	return false
}

// Detect returns matching embedded signatures grouped by product. Process names
// are matched exactly and case-insensitively; an empty map means no matches.
func Detect(processNames []string) map[string][]string {
	matches := make(map[string][]string)
	cfg, err := load()
	if err != nil {
		return matches
	}
	running := make(map[string]struct{}, len(processNames))
	for _, name := range processNames {
		running[strings.ToLower(name)] = struct{}{}
	}
	for product, signatures := range cfg.Signatures {
		for _, signature := range signatures {
			if _, ok := running[strings.ToLower(signature)]; ok {
				matches[product] = append(matches[product], signature)
			}
		}
	}
	return matches
}

// Evaluate matches complete process names case-insensitively and applies the
// requested mode. Silent mode performs no matching and emits no text.
func Evaluate(tool string, processNames []string, mode string) Result {
	if strings.EqualFold(mode, "silent") || !HighRisk(tool) {
		return Result{}
	}
	matches := Detect(processNames)
	products := make([]string, 0, len(matches))
	for product := range matches {
		products = append(products, product)
	}
	sort.Strings(products)
	var detected []string
	for _, product := range products {
		for _, signature := range matches[product] {
			detected = append(detected, fmt.Sprintf("%s (%s)", product, signature))
		}
	}
	if len(detected) == 0 {
		return Result{}
	}
	warning := fmt.Sprintf("[OPSEC WARNING] EDR/AV detected on target: %s. Tool '%s' is high-risk.", strings.Join(detected, ", "), tool)
	if strings.EqualFold(mode, "block") {
		return Result{Warning: "[OPSEC BLOCKED] " + warning + " Execution blocked. Set SLIVER_OPSEC_MODE=warn to override.", Blocked: true}
	}
	return Result{Warning: warning + " Proceeding with caution (mode=warn)."}
}
