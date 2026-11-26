//go:build windows

package mcpserver

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// secureWindowsDirectoryParts walks the supplied components. An existing
// reparse point is rejected before descending; missing directories are created
// only after their already-walked parent has passed the same checks.
func secureWindowsDirectoryParts(workDir string, parts []string) error {
	current := workDir
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("invalid output path component")
		}
		current = filepath.Join(current, part)
		pathPointer, err := windows.UTF16PtrFromString(current)
		if err != nil {
			return fmt.Errorf("encode output directory: %w", err)
		}
		attributes, err := windows.GetFileAttributes(pathPointer)
		if os.IsNotExist(err) {
			if err := os.Mkdir(current, 0o700); err != nil {
				return fmt.Errorf("create output directory: %w", err)
			}
			attributes, err = windows.GetFileAttributes(pathPointer)
		}
		if err != nil {
			return fmt.Errorf("inspect output directory: %w", err)
		}
		if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("output directory must not be a reparse point or symlink")
		}
		if attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return fmt.Errorf("output path component is not a directory")
		}
	}
	return nil
}

func secureWindowsDirectory(workDir, rel string) error {
	parts := strings.Split(rel, string(filepath.Separator))
	return secureWindowsDirectoryParts(workDir, parts[:len(parts)-1])
}

func securePrepareArtifactDirectory(workDir, rel string) (string, error) {
	parts := strings.Split(rel, string(filepath.Separator))
	if err := secureWindowsDirectoryParts(workDir, parts); err != nil {
		return "", err
	}
	path := filepath.Join(workDir, rel)
	if err := os.Chmod(path, 0o700); err != nil {
		return "", fmt.Errorf("secure output directory permissions: %w", err)
	}
	return path, nil
}

// secureWriteArtifact rejects reparse points while walking and creating each
// parent. Windows lacks openat, so path replacement by a concurrently acting
// local attacker remains a TOCTOU limitation; no directory is created before
// its parent has been validated. Final creation never follows a reparse point.
func secureWriteArtifact(workDir, rel string, data []byte) (string, error) {
	path := filepath.Join(workDir, rel)
	if err := secureWindowsDirectory(workDir, rel); err != nil {
		return "", err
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
