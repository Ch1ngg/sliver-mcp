//go:build windows

package mcpserver

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// secureWriteArtifact validates resolved directories and rejects reparse-point
// symlinks. Windows does not provide Unix openat; final creation requests
// FILE_FLAG_OPEN_REPARSE_POINT so a final symlink is never followed.
func secureWriteArtifact(workDir, rel string, data []byte) (string, error) {
	path := filepath.Join(workDir, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("create output directory: %w", err)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", fmt.Errorf("resolve real output directory: %w", err)
	}
	relParent, err := filepath.Rel(workDir, parent)
	if err != nil || relParent == ".." || strings.HasPrefix(relParent, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("real output directory escapes the server work directory")
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("output file must not be a symlink")
	} else if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("inspect output file: %w", err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", fmt.Errorf("encode output path: %w", err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.CREATE_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", fmt.Errorf("create output file without following symlinks: %w", err)
	}
	file := os.NewFile(uintptr(handle), path)
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("secure output file: %w", err)
	}
	_, writeErr := file.Write(data)
	closeErr := file.Close()
	if writeErr != nil {
		return "", fmt.Errorf("write output file: %w", writeErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close output file: %w", closeErr)
	}
	return path, nil
}
