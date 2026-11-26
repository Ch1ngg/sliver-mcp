//go:build !windows

package mcpserver

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// secureWriteArtifact walks from an already resolved WorkDir using directory
// descriptors. Every path component and the final file use O_NOFOLLOW, so a
// symlink cannot redirect creation outside WorkDir between checking and use.
func secureWriteArtifact(workDir, rel string, data []byte) (string, error) {
	rootFD, err := unix.Open(workDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", fmt.Errorf("open work directory: %w", err)
	}
	defer unix.Close(rootFD)

	currentFD := rootFD
	defer func() {
		if currentFD != rootFD {
			_ = unix.Close(currentFD)
		}
	}()
	parts := strings.Split(rel, string(filepath.Separator))
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("invalid output path component")
		}
		if i == len(parts)-1 {
			break
		}
		nextFD, openErr := unix.Openat(currentFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
		if errors.Is(openErr, unix.ENOENT) {
			if err := unix.Mkdirat(currentFD, part, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
				return "", fmt.Errorf("create output directory: %w", err)
			}
			nextFD, openErr = unix.Openat(currentFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
		}
		if openErr != nil {
			return "", fmt.Errorf("open output directory without following symlinks: %w", openErr)
		}
		if currentFD != rootFD {
			_ = unix.Close(currentFD)
		}
		currentFD = nextFD
	}

	name := parts[len(parts)-1]
	fd, err := unix.Openat(currentFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", fmt.Errorf("create output file without following symlinks: %w", err)
	}
	path := filepath.Join(workDir, rel)
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = unix.Close(fd)
		return "", fmt.Errorf("create output file handle")
	}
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
