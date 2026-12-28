package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

func testIdentity() Identity {
	return Identity{
		MasterURL:         "https://master.example.invalid",
		BoxID:             "0123456789abcdef",
		Key:               security.NewSecret(strings.Repeat("a", 64)),
		CertificateSHA256: security.NewSecret(strings.Repeat("b", 64)),
		RelayURL:          "https://relay.example.invalid",
		FleetID:           "f-1",
		Generation:        1,
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testStore(t *testing.T) (Store, Config, string) {
	t.Helper()
	s := Store{Root: t.TempDir()}
	must(t, os.Chmod(s.Root, 0700))
	must(t, s.Init())
	c, err := s.LoadConfig()
	must(t, err)
	return s, c, filepath.Join(s.Root, stateDir, stateName)
}

func contents(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return b
}

func checkMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	st, err := os.Stat(path)
	must(t, err)
	if st.Mode().Perm() != want || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		t.Fatal("incorrect ownership or permissions")
	}
}

func TestInitAndRoundTrip(t *testing.T) {
	s, c, path := testStore(t)
	configPath := filepath.Join(s.Root, configDir, configName)
	checkMode(t, configPath, 0644)
	checkMode(t, filepath.Dir(path), 0700)
	if _, err := s.LoadIdentity(c); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("init must leave the agent unenrolled")
	}
	id := testIdentity()
	must(t, s.SaveIdentity(c, id))
	checkMode(t, path, 0600)
	before := contents(t, path)
	if bytes.Contains(before, []byte("join_key")) || bytes.Contains(before, []byte("enrollment")) {
		t.Fatal("unexpected enrollment data")
	}
	public := []byte("log_level: warn\n")
	must(t, os.WriteFile(configPath, public, 0644))
	must(t, s.Init())
	if !bytes.Equal(public, contents(t, configPath)) || !bytes.Equal(before, contents(t, path)) {
		t.Fatal("init overwrote existing data")
	}
	loaded, err := s.LoadIdentity(c)
	must(t, err)
	if loaded != id {
		t.Fatal("identity did not round trip")
	}
	c.MasterURL = "https://other.example.invalid"
	if got, err := s.LoadIdentity(c); !errors.Is(err, ErrMasterMismatch) || got != (Identity{}) {
		t.Fatal("credentials crossed master boundary")
	}
	if !errors.Is(s.SaveIdentity(c, id), ErrMasterMismatch) {
		t.Fatal("master mismatch not refused")
	}
	id.MasterURL = c.MasterURL
	if !errors.Is(s.SaveIdentity(c, id), ErrMasterMismatch) || !bytes.Equal(before, contents(t, path)) {
		t.Fatal("replaced existing identity after master changed")
	}
}

func TestRemoveIdentity(t *testing.T) {
	s, c, path := testStore(t)
	id := testIdentity()
	must(t, s.SaveIdentity(c, id))
	must(t, s.RemoveIdentity())
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("identity file remains after leave")
	}
	checkMode(t, filepath.Join(filepath.Dir(path), leaveName), 0600)
	if leaving, err := s.LeaveRequested(); err != nil || !leaving {
		t.Fatal("leave request was not recorded")
	}
	if _, err := s.LoadIdentity(c); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("removed identity still loads")
	}
	must(t, s.ClearLeaveRequest())
	if leaving, err := s.LeaveRequested(); err != nil || leaving {
		t.Fatal("leave request did not clear")
	}
	must(t, s.RemoveIdentity())

	must(t, s.SaveIdentity(c, id))
	must(t, os.WriteFile(path, []byte("broken"), 0600))
	if err := s.RemoveIdentity(); !errors.Is(err, ErrCorrupt) {
		t.Fatal("leave should preserve corrupt identity for recovery")
	}
	if !bytes.Equal(contents(t, path), []byte("broken")) {
		t.Fatal("corrupt identity was removed")
	}
}

func TestCorruptStateIsPreserved(t *testing.T) {
	s, c, path := testStore(t)
	id := testIdentity()
	must(t, s.SaveIdentity(c, id))
	original := contents(t, path)
	for _, bad := range [][]byte{
		nil, []byte("{"), []byte("null"),
		append(bytes.Clone(original), 'x'), bytes.Repeat([]byte("X"), maxFileSize+1),
		bytes.Replace(original, []byte(`"version":1`), []byte(`"version":2`), 1),
		bytes.Replace(original, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		bytes.Replace(original, []byte("master."), []byte("other."), 1),
		bytes.Replace(original, []byte(`"version":1`), []byte(`"version":1,"join_key":"PRIVATE"`), 1)} {
		must(t, os.WriteFile(path, bad, 0600))
		got, err := s.LoadIdentity(c)
		if !errors.Is(err, ErrCorrupt) || got != (Identity{}) || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("corrupt identity not safely rejected")
		}
		if !errors.Is(s.SaveIdentity(c, id), ErrCorrupt) || !bytes.Equal(bad, contents(t, path)) {
			t.Fatal("corrupt state overwritten")
		}
	}
}

func TestStateGuards(t *testing.T) {
	for _, kind := range []string{
		"symlink",
		"hardlink",
		"directory",
		"fifo",
		"readable",
		"executable",
		"unsafe-dir",
		"unsafe-parent",
		"linked-dir",
	} {
		t.Run(kind, func(t *testing.T) {
			s, c, p := testStore(t)
			id := testIdentity()
			must(t, s.SaveIdentity(c, id))
			saved := contents(t, p)
			probe := p
			switch kind {
			case "symlink", "directory", "fifo":
				probe = p + ".saved"
				must(t, os.Rename(p, probe))
				switch kind {
				case "symlink":
					must(t, os.Symlink(probe, p))
				case "directory":
					must(t, os.Mkdir(p, 0700))
				case "fifo":
					must(t, syscall.Mkfifo(p, 0600))
				}
			case "hardlink":
				must(t, os.Link(p, p+".link"))
			case "readable":
				must(t, os.Chmod(p, 0644))
			case "executable":
				must(t, os.Chmod(p, 0700))
			case "unsafe-dir":
				must(t, os.Chmod(filepath.Dir(p), 0755))
			case "unsafe-parent":
				must(t, os.Chmod(filepath.Join(s.Root, "var"), 0777))
			case "linked-dir":
				old := filepath.Dir(p)
				must(t, os.Rename(old, old+".saved"))
				must(t, os.Symlink(old+".saved", old))
				probe = filepath.Join(old+".saved", stateName)
			}
			if _, err := s.LoadIdentity(c); !errors.Is(err, ErrUnsafe) {
				t.Fatalf("unsafe read: %v", err)
			}
			if !errors.Is(s.SaveIdentity(c, id), ErrUnsafe) || !bytes.Equal(saved, contents(t, probe)) {
				t.Fatal("unsafe write")
			}
		})
	}
}

func TestConfigGuards(t *testing.T) {
	s, _, _ := testStore(t)
	p := filepath.Join(s.Root, configDir, configName)
	must(t, os.Chmod(p, 0666))
	if _, err := s.LoadConfig(); !errors.Is(err, ErrUnsafe) {
		t.Fatal("writable configuration accepted")
	}
	must(t, os.Rename(p, p+".saved"))
	must(t, os.Symlink(p+".saved", p))
	if !errors.Is(s.Init(), ErrUnsafe) {
		t.Fatal("followed config symlink")
	}
	if err := (Store{Root: "../unsafe"}).Init(); !errors.Is(err, ErrUnsafe) {
		t.Fatal("relative root accepted")
	}
	if !trusted(&syscall.Stat_t{Uid: uint32(os.Geteuid()), Mode: 0600}) ||
		trusted(&syscall.Stat_t{Uid: uint32(os.Geteuid() + 1), Mode: 0600}) {
		t.Fatal("wrong owner check")
	}
}

func TestAtomicReplacement(t *testing.T) {
	s, c, p := testStore(t)
	a := testIdentity()
	b := a
	b.Generation++
	b.Key = security.NewSecret(strings.Repeat("c", 64))
	must(t, s.SaveIdentity(c, a))
	old, err := os.Open(p)
	must(t, err)
	defer old.Close()
	must(t, s.SaveIdentity(c, b))
	before, err := old.Stat()
	must(t, err)
	after, err := os.Stat(p)
	must(t, err)
	if os.SameFile(before, after) {
		t.Fatal("state was modified in place")
	}
	checkMode(t, p, 0600)
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 32; i++ {
			if err := s.SaveIdentity(c, []Identity{a, b}[i%2]); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for i := 0; i < 100; i++ {
		got, err := s.LoadIdentity(c)
		if err != nil || (got != a && got != b) {
			t.Errorf("reader failed, err=%v", err)
			break
		}
	}
	must(t, <-done)
	got, err := s.LoadIdentity(c)
	must(t, err)
	if got != b {
		t.Fatal("unexpected final record")
	}
}

func TestFailedWrites(t *testing.T) {
	s, c, p := testStore(t)
	id := testIdentity()
	must(t, s.SaveIdentity(c, id))
	original := contents(t, p)
	invalid := id
	invalid.Key = security.NewSecret("PRIVATE")
	if err := s.SaveIdentity(c, invalid); !errors.Is(err, errIdentity) || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatal("invalid secret not rejected safely")
	}
	dir, err := s.directory(stateDir, false)
	must(t, err)
	defer syscall.Close(dir)
	must(t, syscall.Flock(dir, syscall.LOCK_EX))
	if err := s.SaveIdentity(c, id); !errors.Is(err, errBusy) {
		t.Fatal("writer ignored lock")
	}
	// Force the final rename to fail after the temporary file was synced.
	must(t, syscall.Mkdirat(dir, "occupied", 0700))
	if !errors.Is(atomicWrite(dir, "occupied", original, 0600), errWrite) {
		t.Fatal("rename error not reported")
	}
	files, err := os.ReadDir(filepath.Dir(p))
	must(t, err)
	if len(files) != 2 || !bytes.Equal(original, contents(t, p)) {
		t.Fatal("temporary file left behind or old state changed")
	}
}

func TestIdentityRedaction(t *testing.T) {
	id := testIdentity()
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%v %+v %#v %q", id, id, id, id)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("example", "identity", id)
	must(t, json.NewEncoder(&buf).Encode(id))
	for _, secret := range []string{id.Key.Reveal(), id.CertificateSHA256.Reveal()} {
		if strings.Contains(buf.String(), secret) {
			t.Fatal("secret leaked")
		}
	}
}

func TestInvalidIdentity(t *testing.T) {
	for _, change := range []func(*Identity){
		func(id *Identity) { id.MasterURL = "http://box" },
		func(id *Identity) { id.BoxID = "id:other" },
		func(id *Identity) { id.Key = security.NewSecret(strings.Repeat("z", 64)) },
		func(id *Identity) { id.CertificateSHA256 = security.NewSecret("bad") },
		func(id *Identity) { id.RelayURL = "https://bad?user" },
		func(id *Identity) { id.RelayURL = "" },
		func(id *Identity) { id.FleetID = "bad/fleet" },
		func(id *Identity) { id.Generation = -1 },
		func(id *Identity) { id.Generation = 1<<30 + 1 },
	} {
		id := testIdentity()
		change(&id)
		if _, err := encode(id); !errors.Is(err, errIdentity) {
			t.Fatal("invalid identity accepted")
		}
	}
	id := testIdentity()
	id.FleetID, id.RelayURL, id.Generation, id.CertificateSHA256 = "", "", 0, security.Secret{}
	data, err := encode(id)
	must(t, err)
	got, err := decode(data)
	must(t, err)
	if got != id {
		t.Fatal("direct identity did not round trip")
	}
}

func TestPrivateControls(t *testing.T) {
	s, c, path := testStore(t)
	id := testIdentity()
	target := strings.Repeat("c", 64) + "/worker"
	must(t, s.SaveIdentity(c, id))
	must(t, s.SaveControls(id, []string{target}))
	file := filepath.Join(filepath.Dir(path), controlsName)
	checkMode(t, file, 0600)
	keys, err := s.LoadControls(id)
	if err != nil || len(keys) != 1 || keys[0] != target {
		t.Fatal("round trip")
	}
	b := contents(t, file)
	if bytes.Contains(b, []byte(id.Key.Reveal())) || bytes.Contains(b, []byte(id.CertificateSHA256.Reveal())) {
		t.Fatal("secret copied")
	}
	changed := id
	changed.Generation++
	if _, err := s.LoadControls(changed); err == nil {
		t.Fatal("enrollment changed")
	}
	if err := s.SaveControls(changed, keys); err == nil {
		t.Fatal("wrong identity")
	}
	must(t, os.Chmod(file, 0644))
	if _, err := s.LoadControls(id); err == nil {
		t.Fatal("unsafe permissions")
	}
	must(t, os.Chmod(file, 0600))
	must(t, os.WriteFile(file, bytes.Replace(b, []byte("worker"), []byte("other"), 1), 0600))
	if _, err := s.LoadControls(id); err == nil {
		t.Fatal("altered file")
	}
	must(t, s.RemoveIdentity())
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("leave kept approvals")
	}
}

func TestServiceApprovalRequiresCurrentMembership(t *testing.T) {
	s, c, path := testStore(t)
	id := testIdentity()
	must(t, s.SaveIdentity(c, id))
	must(t, s.SaveControls(id, []string{strings.Repeat("c", 64) + "/worker"}))
	other := id
	other.Generation++
	must(t, s.SaveIdentity(c, other))
	if _, err := s.LoadControls(id); err == nil {
		t.Fatal("stale enrollment accepted")
	}
	must(t, s.SaveIdentity(c, id))
	must(t, os.WriteFile(filepath.Join(filepath.Dir(path), leaveName), []byte("leave\n"), 0600))
	if _, err := s.LoadControls(id); err == nil {
		t.Fatal("pending leave ignored")
	}
}
