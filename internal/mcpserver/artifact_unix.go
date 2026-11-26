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

// secureOpenArtifactDirectories walks path components without following links.
// The caller owns both returned descriptors; currentFD may equal rootFD.
func secureOpenArtifactDirectories(workDir string, parts []string) (currentFD, rootFD int, err error) {
	rootFD, err = unix.Open(workDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return 0, 0, fmt.Errorf("open work directory: %w", err)
	}
	currentFD = rootFD
	closeOnError := func() {
		if currentFD != rootFD {
			_ = unix.Close(currentFD)
		}
		_ = unix.Close(rootFD)
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			closeOnError()
			return 0, 0, fmt.Errorf("invalid output path component")
		}
		nextFD, openErr := unix.Openat(currentFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
		if errors.Is(openErr, unix.ENOENT) {
			if err := unix.Mkdirat(currentFD, part, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
				closeOnError()
				return 0, 0, fmt.Errorf("create output directory: %w", err)
			}
			nextFD, openErr = unix.Openat(currentFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
		}
		if openErr != nil {
			closeOnError()
			return 0, 0, fmt.Errorf("open output directory without following symlinks: %w", openErr)
		}
		if currentFD != rootFD {
			_ = unix.Close(currentFD)
		}
		currentFD = nextFD
	}
	return currentFD, rootFD, nil
}

// securePrepareArtifactDirectory creates a private directory tree without following symlinks.
func securePrepareArtifactDirectory(workDir, rel string) (string, error) {
	parts := strings.Split(rel, string(filepath.Separator))
	currentFD, rootFD, err := secureOpenArtifactDirectories(workDir, parts)
	if err != nil {
		return "", err
	}
	if currentFD != rootFD {
		defer unix.Close(currentFD)
	}
	defer unix.Close(rootFD)
	if err := unix.Fchmod(currentFD, 0o700); err != nil {
		return "", fmt.Errorf("secure output directory permissions: %w", err)
	}
	return filepath.Join(workDir, rel), nil
}

// secureWriteArtifact uses O_NOFOLLOW for every parent and the final file.
func secureWriteArtifact(workDir, rel string, data []byte) (string, error) {
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) == 0 {
		return "", fmt.Errorf("invalid output path component")
	}
	currentFD, rootFD, err := secureOpenArtifactDirectories(workDir, parts[:len(parts)-1])
	if err != nil {
		return "", err
	}
	if currentFD != rootFD {
		defer unix.Close(currentFD)
	}
	defer unix.Close(rootFD)

	name := parts[len(parts)-1]
	if name == "" || name == "." || name == ".." {
		return "", fmt.Errorf("invalid output path component")
	}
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
