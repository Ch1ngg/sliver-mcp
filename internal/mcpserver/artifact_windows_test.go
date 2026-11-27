//go:build windows

package mcpserver

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestSecureWriteArtifactUsesHandleRelativeTree(t *testing.T) {
	workDir := t.TempDir()
	rel := filepath.Join("nested", "child", "payload.bin")
	path, err := secureWriteArtifact(workDir, rel, []byte("payload"))
	if err != nil {
		t.Fatalf("secureWriteArtifact: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "payload" {
		t.Fatalf("artifact = %q, %v", data, err)
	}
	if _, err := secureWriteArtifact(workDir, rel, []byte("new")); err != nil {
		t.Fatalf("rewrite artifact: %v", err)
	}
	data, err = os.ReadFile(path)
	if err != nil || string(data) != "new" {
		t.Fatalf("truncated artifact = %q, %v", data, err)
	}
}

func TestSecureOpenWindowsArtifactDirectoriesPreventsParentReplacement(t *testing.T) {
	workDir := t.TempDir()
	parent := filepath.Join(workDir, "parent")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	current, root, err := secureOpenWindowsArtifactDirectories(workDir, []string{"parent"})
	if err != nil {
		t.Fatalf("open directory handles: %v", err)
	}
	defer func() {
		if current != root {
			_ = windows.Close(current)
		}
		_ = windows.Close(root)
	}()

	// The handles deliberately omit FILE_SHARE_DELETE. A local attacker must
	// not be able to rename this parent and substitute a reparse point while
	// the final file is created relative to current.
	if err := os.Rename(parent, filepath.Join(workDir, "replaced")); err == nil {
		t.Fatal("open parent directory was renamed despite denying delete sharing")
	}
}
