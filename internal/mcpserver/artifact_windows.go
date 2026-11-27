//go:build windows

package mcpserver

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	windowsFileAddFile             = 0x00000002
	windowsFileAddSubdirectory     = 0x00000004
	windowsArtifactDirectoryAccess = windows.FILE_LIST_DIRECTORY |
		windowsFileAddFile | windowsFileAddSubdirectory |
		windows.FILE_READ_ATTRIBUTES | windows.FILE_WRITE_ATTRIBUTES |
		windows.FILE_TRAVERSE | windows.SYNCHRONIZE
)

// Do not share delete/rename access. While a parent handle is open, another
// local process cannot replace that directory with a junction or symlink.
const windowsArtifactShare = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE

func validateWindowsArtifactHandle(handle windows.Handle, directory bool) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return fmt.Errorf("inspect open output handle: %w", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("output path must not contain a reparse point or symlink")
	}
	isDirectory := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if isDirectory != directory {
		return fmt.Errorf("output path component has the wrong file type")
	}
	return nil
}

func openWindowsArtifactRoot(workDir string) (windows.Handle, error) {
	path, err := windows.UTF16PtrFromString(workDir)
	if err != nil {
		return 0, fmt.Errorf("encode work directory: %w", err)
	}
	handle, err := windows.CreateFile(path, windowsArtifactDirectoryAccess,
		windowsArtifactShare, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, fmt.Errorf("open work directory: %w", err)
	}
	if err := validateWindowsArtifactHandle(handle, true); err != nil {
		_ = windows.Close(handle)
		return 0, err
	}
	return handle, nil
}

// ntCreateArtifactRelative opens exactly one component relative to an already
// validated parent handle. OBJ_DONT_REPARSE applies to this lookup; the caller
// additionally checks the returned handle's attributes before using it.
func ntCreateArtifactRelative(parent windows.Handle, name string, access, disposition, attributes, options uint32) (windows.Handle, error) {
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, fmt.Errorf("encode relative output component: %w", err)
	}
	objectAttributes := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: parent,
		ObjectName:    objectName,
		Attributes:    windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	var ioStatus windows.IO_STATUS_BLOCK
	var handle windows.Handle
	if err := windows.NtCreateFile(&handle, access, &objectAttributes, &ioStatus, nil,
		attributes, windowsArtifactShare, disposition, options, 0, 0); err != nil {
		return 0, err
	}
	return handle, nil
}

// secureOpenWindowsArtifactDirectories returns owned root and current handles.
// Every descent and directory creation is relative to the previous directory
// handle, so replacing an earlier path component cannot redirect later opens.
func secureOpenWindowsArtifactDirectories(workDir string, parts []string) (current, root windows.Handle, err error) {
	root, err = openWindowsArtifactRoot(workDir)
	if err != nil {
		return 0, 0, err
	}
	current = root
	closeOnError := func() {
		if current != root {
			_ = windows.Close(current)
		}
		_ = windows.Close(root)
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			closeOnError()
			return 0, 0, fmt.Errorf("invalid output path component")
		}
		next, openErr := ntCreateArtifactRelative(current, part, windowsArtifactDirectoryAccess,
			windows.FILE_OPEN_IF, windows.FILE_ATTRIBUTE_NORMAL,
			windows.FILE_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT)
		if openErr != nil {
			closeOnError()
			return 0, 0, fmt.Errorf("open or create output directory relative to parent: %w", openErr)
		}
		if validateErr := validateWindowsArtifactHandle(next, true); validateErr != nil {
			_ = windows.Close(next)
			closeOnError()
			return 0, 0, validateErr
		}
		if current != root {
			_ = windows.Close(current)
		}
		current = next
	}
	return current, root, nil
}

func securePrepareArtifactDirectory(workDir, rel string) (string, error) {
	parts := strings.Split(rel, string(filepath.Separator))
	current, root, err := secureOpenWindowsArtifactDirectories(workDir, parts)
	if err != nil {
		return "", err
	}
	defer func() {
		if current != 0 {
			_ = windows.Close(current)
		}
		if root != 0 && root != current {
			_ = windows.Close(root)
		}
	}()

	path := filepath.Join(workDir, rel)
	file := os.NewFile(uintptr(current), path)
	if file == nil {
		return "", fmt.Errorf("wrap output directory handle")
	}
	// Transfer the current handle to os.File so Chmod cannot race a path swap.
	if root == current {
		root = 0
	}
	current = 0
	if err := file.Chmod(0o700); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("secure output directory permissions: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("close output directory: %w", err)
	}
	return path, nil
}

// secureWriteArtifact opens the final file relative to its validated parent
// directory handle. No operation after the root open resolves a full path.
func secureWriteArtifact(workDir, rel string, data []byte) (string, error) {
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) == 0 {
		return "", fmt.Errorf("invalid output path component")
	}
	name := parts[len(parts)-1]
	if name == "" || name == "." || name == ".." {
		return "", fmt.Errorf("invalid output path component")
	}
	current, root, err := secureOpenWindowsArtifactDirectories(workDir, parts[:len(parts)-1])
	if err != nil {
		return "", err
	}
	defer func() {
		if current != root {
			_ = windows.Close(current)
		}
		_ = windows.Close(root)
	}()

	handle, err := ntCreateArtifactRelative(current, name, windows.GENERIC_WRITE|windows.SYNCHRONIZE,
		windows.FILE_OPEN_IF, windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if err != nil {
		return "", fmt.Errorf("create output file relative to parent without following reparse points: %w", err)
	}
	if err := validateWindowsArtifactHandle(handle, false); err != nil {
		_ = windows.Close(handle)
		return "", err
	}
	// FILE_OPEN_IF does not truncate an existing file. Truncate only after the
	// returned handle has passed the reparse-point and file-type checks.
	if err := windows.SetEndOfFile(handle); err != nil {
		_ = windows.Close(handle)
		return "", fmt.Errorf("truncate output file: %w", err)
	}
	path := filepath.Join(workDir, rel)
	file := os.NewFile(uintptr(handle), path)
	if file == nil {
		_ = windows.Close(handle)
		return "", fmt.Errorf("wrap output file handle")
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
