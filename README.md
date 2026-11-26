# sliver-mcp

sliver-mcp

## Evasion tool build prerequisites

`sliver_encrypt_shellcode` uses Go AES-256-CBC with a fresh random 32-byte key and 16-byte IV. It writes raw PKCS#7-padded ciphertext (without an IV prefix), `crypto_keys.nim`, and `keys_reference.txt` below `WorkDir/evasion`.

`sliver_build_loaders` and `sliver_evasion_pipeline` generate Nim source locally, but compiling it requires both `nim` and the MinGW cross-compiler executable `x86_64-w64-mingw32-gcc` on the MCP server host. The templates target Windows amd64. The remote loader uses WinHTTP for its HTTPS payload URL, which defaults to `https://<callback_ip>:443/payload.enc`; the local loader accepts an encrypted payload path as its first argument. Both contain runtime-SSN indirect syscall memory setup and a Windows thread-pool callback. `enable_patches` enables the provided AMSI/ETW patch routines. These implementation details are not a claim or guarantee of Defender or EDR bypass.

Compiler start failures, nonzero exits, and missing or zero-byte `.exe` outputs are tool errors. `sliver_preflight_defender` is a local Windows-only `MpCmdRun.exe -Scan -ScanType 3 -File` check: exit code 0 is `CLEAN`, exit code 2 is `DETECTED`, and every other exit, timeout, or start failure is an error.
