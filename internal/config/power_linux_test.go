package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPowerApprovalLifecycle(t *testing.T) {
	s, c, path := testStore(t)
	id := testIdentity()
	f := filepath.Join(filepath.Dir(path), powerName)
	if s.ApprovePower(id) == nil {
		t.Fatal("unenrolled approval")
	}
	must(t, s.SaveIdentity(c, id))
	if s.PowerApproved(id) {
		t.Fatal("enabled by default")
	}
	must(t, s.ApprovePower(id))
	checkMode(t, f, 0600)
	if !s.PowerApproved(id) {
		t.Fatal("approval missing")
	}
	other := id
	other.Generation++
	must(t, s.SaveIdentity(c, other))
	if s.PowerApproved(other) || s.PowerApproved(id) || s.ApprovePower(id) == nil {
		t.Fatal("wrong enrollment")
	}
	must(t, s.ApprovePower(other))
	must(t, os.Chmod(f, 0644))
	if s.PowerApproved(other) || s.ApprovePower(other) == nil {
		t.Fatal("unsafe approval")
	}
	must(t, s.DisablePower())
	must(t, os.Symlink(path, f))
	if s.PowerApproved(other) || s.ApprovePower(other) == nil {
		t.Fatal("symlink accepted")
	}
	must(t, s.DisablePower())
	must(t, s.ApprovePower(other))
	must(t, os.WriteFile(f, []byte("edited"), 0600))
	if s.PowerApproved(other) {
		t.Fatal("tampered approval")
	}
	must(t, s.ApprovePower(other))
	must(t, s.RemoveIdentity())
	if _, err := os.Lstat(f); !os.IsNotExist(err) || s.PowerApproved(other) {
		t.Fatal("leave retained approval")
	}
}
