package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHistoryPrivateLifecycle(t *testing.T) {
	store, c, path := testStore(t)
	id := testIdentity()
	must(t, store.SaveIdentity(c, id))
	h := HistoryFiles{store, id}
	dir := filepath.Join(filepath.Dir(path), "history")
	data := []byte("[[123,456]]")
	if h.Write(0, data) == nil {
		t.Fatal("created unprovisioned directory")
	}
	must(t, os.Mkdir(dir, 0700))
	for _, index := range []int{-1, HistorySlots} {
		if h.Write(index, data) == nil {
			t.Fatal("unbounded slot")
		}
	}
	must(t, h.Write(0, data))
	f := filepath.Join(dir, slotName(0))
	checkMode(t, f, 0600)
	seen := 0
	must(t, h.Read(func(i int, p []byte) {
		seen++
		if i != 0 || string(p) != string(data) {
			t.Fatal("wrong data")
		}
	}))
	if seen != 1 {
		t.Fatal("missing data")
	}
	denied := func() {
		t.Helper()
		if h.Read(func(int, []byte) { t.Fatal("unsafe data returned") }) == nil {
			t.Fatal("unsafe data accepted")
		}
	}
	must(t, os.Chmod(dir, 0755))
	denied()
	must(t, os.Chmod(dir, 0700))
	must(t, os.Chmod(f, 0644))
	denied()
	if h.Write(0, data) == nil {
		t.Fatal("replaced unsafe file")
	}
	must(t, os.Chmod(f, 0600))
	must(t, os.WriteFile(f, []byte("{}"), 0600))
	denied()
	must(t, h.Write(0, data))
	other := id
	other.Generation++
	must(t, store.SaveIdentity(c, other))
	if h.Write(0, data) == nil {
		t.Fatal("stale writer")
	}
	h.ID = other
	denied()
	must(t, h.Write(0, data))
	must(t, h.Write(0, nil))
	must(t, os.Symlink(path, f))
	denied()
	if h.Write(0, data) == nil {
		t.Fatal("followed symlink")
	}
	must(t, os.Remove(f))
	must(t, h.Write(0, data))
	must(t, store.RemoveIdentity())
	if _, err := os.Lstat(f); !os.IsNotExist(err) || h.Write(0, data) == nil {
		t.Fatal("leave retained or recreated history")
	}
}
