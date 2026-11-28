# sliver-mcp

`sliver-mcp` is a Go Model Context Protocol (MCP) server for an **authorized** Sliver 1.7.9 teamserver. It exposes the 82 legacy reference tools plus `sliver_execute_bof` (83 tools total), the live `sliver://sessions` resource, stdio, and authenticated Streamable HTTP at `/mcp`.

Use it only on systems and engagements where you have explicit permission. Many tools execute commands, change targets, handle credentials, generate implants, or destroy sessions and listener jobs. A successful connection is not authorization to invoke every tool.

## Requirements

- Go 1.27.3 or a compatible newer Go toolchain when building from source.
- A Sliver 1.7.9 operator `gui.cfg`. The supplied direct-mTLS profile is used without WireGuard wrapping; keep the configuration and its key material private.
- No C compiler or CGO: the server and its pure-Go SQLite driver build with `CGO_ENABLED=0`.
- Optional, only for compiling the evasion loaders on the MCP server: `nim` and `x86_64-w64-mingw32-gcc`. Neither dependency is bundled or installed by this project.
- `sliver_preflight_defender` additionally requires a Windows MCP server host with `MpCmdRun.exe`.

## Install

### From a tagged release

Download the archive matching the MCP **server** host, not the client host:

| Server platform | Asset |
| --- | --- |
| Linux amd64 | `sliver-mcp_<tag>_linux_amd64.tar.gz` |
| Linux arm64 | `sliver-mcp_<tag>_linux_arm64.tar.gz` |
| macOS amd64 | `sliver-mcp_<tag>_darwin_amd64.tar.gz` |
| macOS arm64 | `sliver-mcp_<tag>_darwin_arm64.tar.gz` |
| Windows amd64 | `sliver-mcp_<tag>_windows_amd64.zip` |

Each GitHub Release also contains `SHA256SUMS`, which lists all five archives. Verify only the archive you downloaded before unpacking it:

```sh
# macOS: replace this example with the exact archive filename you downloaded.
grep -F 'sliver-mcp_<tag>_darwin_arm64.tar.gz' SHA256SUMS | shasum -a 256 -c -

# Linux: check downloaded archives and ignore entries for files not present.
sha256sum --ignore-missing -c SHA256SUMS
```

Unix archives contain `sliver-mcp`, `README.md`, and `LICENSE`; the Windows archive contains `sliver-mcp.exe` and those documents. Binaries are built without CGO and with `-trimpath -ldflags="-s -w"`. Tags matching `v*` run tests before building and publishing these assets. No Docker image is published.

### From source

```sh
git clone https://github.com/Ch1ngg/sliver-mcp.git
cd sliver-mcp
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o sliver-mcp ./cmd/sliver-mcp
```

For development, run `go test ./...`, `go vet ./...`, and `go build ./cmd/sliver-mcp`. Tests use fake RPC backends and temporary state databases; they do not need Sliver credentials.

## Configuration

Flags override environment variables, which override defaults. `--config` or `SLIVER_CONFIG` is always required.

| Flag | Environment | Default / meaning |
| --- | --- | --- |
| `--transport` | none | `stdio`; also accepts `http` |
| `--config` | `SLIVER_CONFIG` | Required path to the Sliver operator config on the MCP server |
| `--listen` | `SLIVER_MCP_LISTEN` | `127.0.0.1:8080` |
| `--token` | `SLIVER_MCP_TOKEN` | HTTP credential; generated if omitted in HTTP mode |
| `--state-db` | `SLIVER_STATE_DB` | `~/.sliver-mcp/engagement_state.db` |
| `--work-dir` | `SLIVER_WORK_DIR` | `~/.sliver-mcp/work` |
| `--opsec-mode` | `SLIVER_OPSEC_MODE` | `warn`; also accepts `block` and `silent` |

Newly created state/work directories use mode `0700`; the SQLite database and downloaded artifacts use `0600` on platforms with Unix permission bits. Existing directory permissions are not a substitute for an operator reviewing them. Keep the operator config, token, database, exports, and work directory out of source control and client-visible shared folders.

## stdio

Stdout is reserved for MCP frames. Diagnostics go to stderr; do not wrap the process in a command that writes banners or logs to stdout.

```sh
sliver-mcp \
  --transport stdio \
  --config /private/operator/gui.cfg \
  --state-db /private/engagement/engagement_state.db \
  --work-dir /private/engagement/work
```

A secret-free MCP client configuration is provided in [`mcp.json.example`](mcp.json.example):

```json
{
  "mcpServers": {
    "sliver": {
      "command": "sliver-mcp",
      "args": [
        "--transport", "stdio",
        "--config", "/absolute/path/to/private/gui.cfg",
        "--state-db", "/absolute/path/to/private/engagement_state.db",
        "--work-dir", "/absolute/path/to/private/work"
      ]
    }
  }
}
```

Replace the command and paths with values valid on the MCP server. The example contains paths only, never operator configuration contents, tokens, usernames, passwords, certificates, or keys.

## Streamable HTTP

Start HTTP on loopback with a token supplied through the environment (flags take precedence if both are set):

```sh
read -rsp "Sliver MCP token: " SLIVER_MCP_TOKEN; echo
export SLIVER_MCP_TOKEN
sliver-mcp --transport http \
  --config /private/operator/gui.cfg \
  --listen 127.0.0.1:8080 \
  --state-db /private/engagement/engagement_state.db \
  --work-dir /private/engagement/work
```

If no token is supplied, the server generates 32 random bytes and prints the 64-character hexadecimal token exactly once to stderr. Store it in a secret manager; do not commit it, place it in a client example, or expose it in logs. Supplied tokens are not printed. Prefer a long, randomly generated token and rotate it when exposure is suspected.

Only the exact `/mcp` route serves MCP. `/sse`, `/mcp/`, and all other paths return 404. GET, POST, and DELETE on `/mcp` require authentication. The server accepts either the raw token or the Bearer form and compares SHA-256 digests in constant time. MCP sessions have a 30-minute idle timeout. SDK localhost/DNS-rebinding protection and cross-origin protection remain enabled.

The following initialization requests demonstrate both authorization forms. They use the token already present in the environment rather than embedding a secret in the JSON or source tree:

```sh
# Raw Authorization value.
curl --fail-with-body --include http://127.0.0.1:8080/mcp \
  -H "Authorization: ${SLIVER_MCP_TOKEN}" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl-example","version":"1.0.0"}}}'

# Bearer Authorization value.
curl --fail-with-body --include http://127.0.0.1:8080/mcp \
  -H "Authorization: Bearer ${SLIVER_MCP_TOKEN}" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl-example","version":"1.0.0"}}}'
```

For a real MCP client, configure its Streamable HTTP URL as `http://127.0.0.1:8080/mcp` and set the same header on every request. Clients that support environment interpolation can use `Authorization: Bearer ${SLIVER_MCP_TOKEN}`; otherwise, inject the secret through the client's credential mechanism. After initialization, follow the MCP protocol's session-header requirements. HTTP is plaintext: for any non-loopback deployment, put the server behind a correctly configured TLS reverse proxy and preserve host/origin protections.

SIGINT/SIGTERM triggers graceful HTTP shutdown. MCP sessions close before the shared Sliver backend; pivots, state, and the connection are then closed. This local shutdown is not target cleanup.

## Tools (83)

Tool arguments and JSON schemas are available through MCP `tools/list`; `sliver_help` returns the same categorized index at runtime.

### Connection, listeners, and help — 9

`sliver_status`, `sliver_reconnect`, `sliver_help`, `sliver_jobs`, `sliver_start_https_listener`, `sliver_start_http_listener`, `sliver_start_dns_listener`, `sliver_stop_job`, `sliver_operators`.

### Sessions and beacons — 7

`sliver_sessions`, `sliver_session_info`, `sliver_beacons`, `sliver_kill_session`, `sliver_kill_beacon`, `sliver_rename_session`, `sliver_rename_beacon`.

`sliver_sessions` can auto-register session hosts in the local state database. Session and beacon kill/rename tools change live state. The `new_name` field of `sliver_rename_session` temporarily does not support Chinese characters.

### Implant generation — 3

`sliver_generate`, `sliver_regenerate_implant`, `sliver_implant_builds`.

### Execution and token operations — 13

`sliver_execute`, `sliver_execute_assembly`, `sliver_execute_shellcode`, `sliver_sideload`, `sliver_execute_bof`, `sliver_get_system`, `sliver_make_token`, `sliver_run_as`, `sliver_impersonate`, `sliver_revert_to_self`, `sliver_migrate`, `sliver_terminate_process`, `sliver_process_dump`.

`sliver_execute_bof` executes a local `.o`/`.obj` through Sliver's native BOF path. `entry_point` defaults to `go`; `args_base64` must contain a complete packed BOF argument buffer, including the outer little-endian `uint32` length. Omitting it sends the standard four-byte empty argument buffer.

### Filesystem — 8

`sliver_ls`, `sliver_cd`, `sliver_pwd`, `sliver_upload`, `sliver_download`, `sliver_rm`, `sliver_mkdir`, `sliver_screenshot`.

### Process and network inventory — 3

`sliver_ps`, `sliver_netstat`, `sliver_ifconfig`.

### Registry, services, and environment — 8

`sliver_registry_read`, `sliver_registry_write`, `sliver_registry_create_key`, `sliver_start_service`, `sliver_stop_service`, `sliver_remove_service`, `sliver_get_env`, `sliver_set_env`.

### Evasion — 4

`sliver_encrypt_shellcode`, `sliver_build_loaders`, `sliver_evasion_pipeline`, `sliver_preflight_defender`.

### Post-exploitation and OPSEC — 4

`sliver_discovery`, `sliver_lateral_check`, `sliver_collect_evidence`, `sliver_opsec_check`.

### Pivoting — 5

`sliver_socks_start`, `sliver_socks_stop`, `sliver_portfwd_add`, `sliver_portfwd_list`, `sliver_portfwd_rm`.

SOCKS defaults to `127.0.0.1:1081`. Listener IDs and bind addresses are local MCP-server state, not fabricated Sliver tunnel IDs. Reconnect and shutdown close the previous pivot generation.

### Engagement state — 11

`sliver_state_add_target`, `sliver_state_targets`, `sliver_state_auto_discover`, `sliver_state_add_cred`, `sliver_state_creds`, `sliver_state_add_finding`, `sliver_state_findings`, `sliver_state_log_access`, `sliver_state_summary`, `sliver_state_export`, `sliver_state_add_pivot`.

### Cleanup — 2

`sliver_cleanup_target`, `sliver_full_cleanup`.

### C2 websites — 2

`sliver_website_add`, `sliver_websites`.

### Basic playbooks — 4

`sliver_playbook_initial_recon`, `sliver_playbook_privesc_check`, `sliver_playbook_cred_harvest`, `sliver_playbook_persist_check`.

The playbooks can execute multiple operations and modify local engagement state; review their behavior and authorization before calling them. In particular, credential-harvest and persistence playbooks are not read-only.

## Sessions resource

Read `sliver://sessions` to obtain the current interactive session inventory as `application/json`. The resource refreshes from Sliver on every read. It does not represent beacons; use `sliver_beacons` for that inventory.

## Local paths, remote paths, and artifacts

There are two different filesystems:

- **MCP-server-local paths:** `gui.cfg`, the state database, `WorkDir`, input assemblies/shellcode/DLLs, Nim outputs, evidence, dumps, screenshots, and download destinations. These paths are resolved on the machine running `sliver-mcp`, not on the MCP client's machine.
- **Target-remote paths:** `path`, `remote_path`, registry paths, service names, and command arguments used with a session. These refer to the selected Sliver target.

`save_to` and similar artifact outputs are relative to `WorkDir`. For downloads, omitting `save_to` returns base64 for a small file or a size warning for a large file; it does not create a default download artifact. Large downloads require a server-local `save_to` path. Screenshots default to `WorkDir/screenshot.png`, and process dumps default to `WorkDir/procdump.dmp`. Evidence defaults to `WorkDir/evidence/<session-id-prefix>`, and evasion output defaults below `WorkDir/evasion`. Artifact handling rejects resolved path and symlink escapes, including final-component symlinks. On Windows, every directory descent and the final file open uses `NtCreateFile` relative to the already validated parent handle with `OBJ_DONT_REPARSE`; handles deny delete/rename sharing, so path replacement cannot redirect a validated parent. Downloaded files are written with mode `0600` where supported.

## SQLite and secret handling

**The engagement database is unencrypted SQLite.** Targets, credentials, access events, findings, and pivot paths are stored in plaintext, matching the reference behavior. `sliver_state_creds` and `sliver_state_export` can return those secrets to the MCP client. File modes `0700`/`0600` restrict access but do not encrypt data at rest.

Use an encrypted disk and a private state directory, restrict MCP client access, protect backups and exports, and securely erase temporary verification databases according to local policy. Do not reuse real credentials in examples or tests. The work directory can contain equally sensitive target data, shellcode keys, screenshots, dumps, and evidence.

## OPSEC behavior

The embedded, editable `assets/edr_processes.json` defines exact, case-insensitive process-name signatures and the high-risk tools that require a preflight process inventory. `sliver_opsec_check` reports matches; it is not proof that a host is safe or that a security product is absent.

- `warn` (default): perform the preflight and prepend a warning when signatures match, then allow the operation.
- `block`: return an error instead of performing the high-risk operation when signatures match.
- `silent`: skip preflight matching and warning text. This reduces local checks, not target-side telemetry.

For high-risk tools in `warn` and `block`, failure to obtain or decode the target process inventory is an error (fail closed). OPSEC checks do not make execution, implant generation, token operations, evasion, or pivoting safe.

## Cleanup behavior

Cleanup is destructive and must be separately authorized:

- `sliver_cleanup_target` force-removes only paths in the embedded `assets/cleanup_manifest.json` on the selected Windows target, distinguishes deleted/not-found/errors, then checks scheduled tasks and selected `C:\Users\Public` artifacts. It does not claim complete forensic remediation.
- `sliver_full_cleanup` attempts to kill **every active interactive session** and stop **every listener job** visible to the operator. It reports partial failures rather than hiding them. It does not enumerate or kill beacons.

Neither tool securely erases the MCP server's SQLite database, exports, work directory, backups, or client logs. Local shutdown likewise does not remove target artifacts or stop C2 infrastructure. Plan remote and local cleanup independently, verify the results, and preserve evidence when the engagement requires it.

## Evasion build prerequisites and limitations

`sliver_encrypt_shellcode` uses Go AES-256-CBC with a fresh random 32-byte key and 16-byte IV. It writes raw PKCS#7-padded ciphertext (without an IV prefix), `crypto_keys.nim`, and `keys_reference.txt` below `WorkDir/evasion`. Treat the generated key and IV files as secrets.

`sliver_build_loaders` and `sliver_evasion_pipeline` generate Nim source locally, but compiling it requires both `nim` and `x86_64-w64-mingw32-gcc` on the MCP server host. The templates target Windows amd64. The remote loader uses WinHTTP for its HTTPS payload URL, which defaults to `https://<callback_ip>:443/payload.enc`; the local loader accepts an encrypted payload path as its first argument. Both contain runtime-SSN indirect syscall memory setup and a Windows thread-pool callback. `enable_patches` enables the provided AMSI/ETW patch routines.

Compiler start failures, nonzero exits, and missing or zero-byte `.exe` outputs are tool errors. `sliver_preflight_defender` runs a local Windows-only `MpCmdRun.exe -Scan -ScanType 3 -File` check: exit code 0 is `CLEAN`, exit code 2 is `DETECTED`, and every other exit, timeout, or start failure is an error.

**No loader template or pipeline result is a claim or guarantee of Defender/EDR bypass.** Cross-compiling the server is not runtime validation of the generated loaders. Defender results apply only to the scanned server-local file at that time.

## Verification boundaries

The supported RPC dependency is pinned to Sliver `v1.7.9`. Release automation cross-builds all five targets with `CGO_ENABLED=0`, but compilation is not equivalent to running the binary on every OS/architecture. Live validation for this delivery was limited to an authorized Ubuntu session and read-only inventory, `pwd`, a small `ls`, `ps`, `netstat`, `ifconfig`, and `/usr/bin/whoami`; destructive, implant, shellcode, token, pivot, upload/download, registry/service, evasion, cleanup, and credential/persistence-playbook paths were not exercised against the live server. Windows-only behavior and external Nim/MinGW builds require separate authorized validation.

## License

GPL-3.0. The resulting binary directly links Sliver's GPL-3.0 Go packages; see [`LICENSE`](LICENSE).
