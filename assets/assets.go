// Package assets contains immutable configuration embedded in the server.
package assets

import _ "embed"

// EDRProcesses is the reference EDR signature and high-risk tool configuration.
//
//go:embed edr_processes.json
var EDRProcesses []byte
