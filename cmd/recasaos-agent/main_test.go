package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/buildinfo"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/compat"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/providers/docker"
	hostprovider "github.com/ReCasaOS/ReCasaOS-Agent/internal/providers/system"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

func TestHelp(t *testing.T) {
	for _, args := range [][]string{nil, {"-h"}, {"--help"}} {
		var out, errOut bytes.Buffer
		if code := run(args, nil, &out, &errOut); code != 0 || errOut.Len() != 0 {
			t.Fatalf("help %v returned %d, stderr %q", args, code, errOut.String())
		}
		if strings.Contains(out.String(), "--code CODE") {
			t.Fatal("inline enrollment is still advertised")
		}
		for _, want := range []string{"Usage: recasaos-agent", "--help", "--version", "join --code -", "resume", "status", "leave"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("help %v missing %q", args, want)
			}
		}
	}
}

func TestVersion(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"--version"}, nil, &out, &errOut)
	if code != 0 || out.String() != "ReCasaOS-Agent "+buildinfo.Version()+"\n" || errOut.Len() != 0 ||
		!regexp.MustCompile(`^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}$`).MatchString(buildinfo.Version()) {
		t.Fatalf("version returned %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
}

func TestInvalidArgumentsNeverEchoInput(t *testing.T) {
	const marker = "synthetic-private-value"
	for _, args := range [][]string{
		{marker},
		{"--code=" + marker},
		{"join", "--code"},
		{"join", "--code", marker, "--elite-cert"},
		{"join", "--elite-cert"},
		{"join", "--elite-cert", "--code", "-", "--elite-cert"},
		{"status", "--elite-cert"},
		{"resume", "--code", marker},
		{"resume", "--docker-inventory", "--docker-inventory"},
		{"join", "--code", marker, "--docker-inventory"},
		{"status", "--docker-inventory"},
		{"resume", "--elite-cert"},
		{"--version", marker},
		{"--help", marker},
		{"--unknown"},
	} {
		var out, errOut bytes.Buffer
		code := run(args, nil, &out, &errOut)
		if code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), "--help") {
			t.Errorf("invalid input should return 2 with a usage hint on stderr")
		}
		if strings.Contains(errOut.String(), marker) {
			t.Error("argument value leaked to stderr")
		}
	}
}

func TestJoinRejectsInvalidCodeWithoutDisclosure(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := (config.Store{Root: root}).Init(); err != nil {
		t.Fatal(err)
	}
	const marker = "synthetic-private-value"
	var out, errOut bytes.Buffer
	if code := run([]string{"join", "--code", marker, "--root", root}, nil, &out, &errOut); code != 2 || strings.Contains(out.String()+errOut.String(), marker) {
		t.Fatal("invalid enrollment code was accepted or disclosed")
	}
}

func TestJoinRefusesUnimplementedPrivateNetworkEnrollment(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := (config.Store{Root: root}).Init(); err != nil {
		t.Fatal(err)
	}
	const joinKey = "synthetic-one-time-network-key"
	wire := map[string]string{
		"u": "https://master.example.invalid", "b": "0123456789abcdef",
		"k": strings.Repeat("a", 64), "r": "https://relay.example.invalid", "j": joinKey,
	}
	data, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	code := base64.RawURLEncoding.EncodeToString(data)
	var rejected bytes.Buffer
	if run([]string{"join", "--code", code, "--root", root}, nil, &rejected, &rejected) != 2 || strings.Contains(rejected.String(), code) {
		t.Fatal("inline enrollment was accepted or disclosed")
	}
	for _, input := range []string{code, code + "\n", code + "\r\n"} {
		var out, errOut bytes.Buffer
		result := run([]string{"join", "--code", "-", "--root", root}, strings.NewReader(input), &out, &errOut)
		if result != 1 || !strings.Contains(errOut.String(), "Private-network enrollment is not supported") {
			t.Fatal("private-network join key should be refused before dialing")
		}
		if strings.Contains(out.String()+errOut.String(), joinKey) || strings.Contains(out.String()+errOut.String(), code) {
			t.Fatal("enrollment data leaked in CLI output")
		}
	}
}

func TestOneTimeJoinRequiresFreshDirectTarget(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store := config.Store{Root: root}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	const master = "https://master.example.invalid"
	fields := map[string]string{"u": master, "k": strings.Repeat("c", 64), "b": "0123456789abcdef"}
	args := []string{"join", "--code", "-", "--once", "--root", root}
	check := func(want string) {
		t.Helper()
		data, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		code := base64.RawURLEncoding.EncodeToString(data)
		var out bytes.Buffer
		if run(args, strings.NewReader(code), &out, &out) != 1 || !strings.Contains(out.String(), want) ||
			strings.Contains(out.String(), code) || strings.Contains(out.String(), fields["k"]) {
			t.Fatal("setup failed to reject input safely")
		}
	}
	check("One-time setup requires")
	if err := os.WriteFile(filepath.Join(root, "etc/recasaos-agent/config.yaml"), []byte("master_url: "+master+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fields["u"] = "https://other.example.invalid"
	check("does not match")
	fields["u"] = master
	fields["r"] = "https://relay.example.invalid"
	check("One-time setup requires")
	delete(fields, "r")
	data, _ := json.Marshal(fields)
	parsed, err := fleet.ParseCode(base64.RawURLEncoding.EncodeToString(data))
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := parsed.ForEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if err = store.SaveIdentity(cfg, id); err != nil {
		t.Fatal(err)
	}
	fields["b"] = "fedcba9876543210"
	check("One-time setup requires")
	if got, err := store.LoadIdentity(cfg); err != nil || got != id {
		t.Fatal("existing enrollment changed")
	}
	for _, flag := range []string{"--once", "--elite-cert"} {
		if _, ok := parseOptions(append(args[1:], flag), "join"); ok {
			t.Fatal("incompatible setup option accepted")
		}
	}
}

func TestJoinCodePipeBoundsAndRedaction(t *testing.T) {
	const marker = "synthetic-private-value"
	const limit = 16 << 10
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := (config.Store{Root: root}).Init(); err != nil {
		t.Fatal(err)
	}
	large := strings.NewReader(strings.Repeat("x", 2*limit))
	for _, tc := range []struct {
		input io.Reader
		want  string
	}{
		{strings.NewReader(""), "Expected one"},
		{strings.NewReader(marker + "\nsecond"), "Expected one"},
		{strings.NewReader(marker + "\rsecond"), "Expected one"},
		{io.MultiReader(strings.NewReader(marker), iotest.ErrReader(errors.New(marker))), "Expected one"},
		{large, "Expected one"},
		{strings.NewReader(strings.Repeat("!", limit+1) + "\r\n"), "Expected one"},
		{strings.NewReader(strings.Repeat("!", limit) + "\r\n"), "Invalid Fleet enrollment code"},
		{strings.NewReader(marker), "Invalid Fleet enrollment code"},
	} {
		var out, errOut bytes.Buffer
		args := []string{"join", "--root", root, "--code", "-"}
		if run(args, tc.input, &out, &errOut) != 1 || out.Len() != 0 ||
			!strings.Contains(errOut.String(), tc.want) || strings.Contains(errOut.String(), marker) {
			t.Fatal("unexpected response to invalid piped input")
		}
	}
	if large.Len() < limit-3 {
		t.Fatal("read beyond the input bound")
	}
	if _, err := os.Stat(filepath.Join(root, "var/lib/recasaos-agent/identity.json")); !os.IsNotExist(err) {
		t.Fatal("invalid input must not save an identity")
	}
}

func TestStatusAndLeave(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store := config.Store{Root: root}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	for _, command := range []struct {
		args []string
		want string
	}{{[]string{"status", "--root", root}, "Not joined to Fleet."}, {[]string{"leave", "--root", root}, "Fleet identity removed."}} {
		var out, errOut bytes.Buffer
		if code := run(command.args, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), command.want) || errOut.Len() != 0 {
			t.Fatalf("%s command did not report expected state", command.args[0])
		}
	}
	c, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	id := config.Identity{
		MasterURL: "https://master.example.invalid", BoxID: "0123456789abcdef",
		Key: security.NewSecret(strings.Repeat("a", 64)),
	}
	if err := store.SaveIdentity(c, id); err != nil {
		t.Fatal(err)
	}
	var statusOut, statusErr bytes.Buffer
	if code := run([]string{"status", "--root", root}, nil, &statusOut, &statusErr); code != 0 || !strings.Contains(statusOut.String(), "Fleet identity saved") || statusErr.Len() != 0 {
		t.Fatal("status did not report saved local identity")
	}
	var leaveOut, leaveErr bytes.Buffer
	if code := run([]string{"leave", "--root", root}, nil, &leaveOut, &leaveErr); code != 0 || !strings.Contains(leaveOut.String(), "Fleet identity removed") || leaveErr.Len() != 0 {
		t.Fatal("leave command did not remove local identity")
	}
}

func TestLeaveStopsJoinWatcher(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store := config.Store{Root: root}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	c, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	id := config.Identity{
		MasterURL: "https://master.example.invalid", BoxID: "0123456789abcdef",
		Key: security.NewSecret(strings.Repeat("a", 64)),
	}
	if err := store.SaveIdentity(c, id); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var saved atomic.Bool
	saved.Store(true)
	go stopWhenIdentityChanges(ctx, cancel, store, c, id, id, &saved)
	if err := store.RemoveIdentity(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("leave did not stop the active join watcher")
	}
}

func TestStagedInitAndCheck(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	invoke := func(command string, want int) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := run([]string{command, "--root", root}, nil, &out, &errOut)
		if code != want || (code == 0) != (errOut.Len() == 0) || (code == 0) != (out.Len() > 0) {
			t.Fatalf("%s exit %d, wanted %d", command, code, want)
		}
		if strings.Contains(out.String()+errOut.String(), "PRIVATE") {
			t.Fatal("sensitive CLI output")
		}
	}
	invoke("check-config", 1)
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatal("check-config created files")
	}
	invoke("init", 0)
	invoke("check-config", 0)
	conf := filepath.Join(root, "etc/recasaos-agent/config.yaml")
	state := filepath.Join(root, "var/lib/recasaos-agent/identity.json")
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatal("unexpected state before enrollment")
	}
	if err := os.WriteFile(state, []byte("PRIVATE"), 0600); err != nil {
		t.Fatal(err)
	}
	invoke("check-config", 1)
	invoke("init", 1)
	if err := os.WriteFile(conf, []byte("master_url: https://PRIVATE@box"), 0644); err != nil {
		t.Fatal(err)
	}
	invoke("check-config", 1)
	invoke("init", 1)
	for _, p := range []string{conf, state} {
		data, err := os.ReadFile(p)
		if err != nil || !bytes.Contains(data, []byte("PRIVATE")) {
			t.Fatal("invalid files modified")
		}
	}
}

func TestEliteCertificateRequiredWhenSelected(t *testing.T) {
	if config.PublicBeta {
		t.Skip("workstation-only certificate exception")
	}
	store := config.Store{Root: t.TempDir()}
	if err := os.Chmod(store.Root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	const url = "https://elite.example.invalid"
	if err := os.WriteFile(filepath.Join(store.Root, "etc/recasaos-agent/config.yaml"), []byte("master_url: "+url+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	key, pin := strings.Repeat("c", 64), strings.Repeat("d", 64)
	data, err := json.Marshal(map[string]string{"u": url, "b": "0123456789abcdef", "k": key, "f": pin})
	if err != nil {
		t.Fatal(err)
	}
	code := base64.RawURLEncoding.EncodeToString(data)
	var out, errOut bytes.Buffer
	got := run([]string{"join", "--root", store.Root, "--code", "-", "--elite-cert"}, strings.NewReader(code), &out, &errOut)
	if got != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "missing or unsafe") {
		t.Fatal("expected pre-dial certificate failure")
	}
	for _, secret := range []string{code, key, pin} {
		if strings.Contains(errOut.String(), secret) {
			t.Fatal("enrollment details leaked")
		}
	}
	if _, err := store.LoadIdentity(config.Config{}); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected state after failed join")
	}
}

func TestResumeRejectsInvalidOrLeavingState(t *testing.T) {
	store := config.Store{Root: t.TempDir()}
	if err := os.Chmod(store.Root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	id := config.Identity{
		MasterURL: "https://master.example.invalid", BoxID: "0123456789abcdef",
		Key:               security.NewSecret(strings.Repeat("a", 64)),
		CertificateSHA256: security.NewSecret(strings.Repeat("b", 64)),
	}
	refuse := func(reason string) {
		t.Helper()
		var out, errOut bytes.Buffer
		if run([]string{"resume", "--root", store.Root}, nil, &out, &errOut) != 1 ||
			out.Len() != 0 || !strings.Contains(errOut.String(), reason) {
			t.Fatal("expected resume refusal before connecting")
		}
		for _, secret := range []string{id.BoxID, id.Key.Reveal(), id.CertificateSHA256.Reveal()} {
			if strings.Contains(errOut.String(), secret) {
				t.Fatal("resume disclosed identity")
			}
		}
	}
	refuse("No saved Fleet identity")
	if err := store.SaveIdentity(cfg, id); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(store.Root, "var/lib/recasaos-agent")
	leave := filepath.Join(state, "leave.request")
	if err := os.WriteFile(leave, []byte("leave\n"), 0600); err != nil {
		t.Fatal(err)
	}
	refuse("leave state")
	if pending, err := store.LeaveRequested(); err != nil || !pending {
		t.Fatal("resume cleared a pending leave")
	}
	if err := store.ClearLeaveRequest(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.Root, "etc/recasaos-agent/config.yaml"), []byte("master_url: https://different.example.invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	refuse("does not match")
	if got, err := store.LoadIdentity(cfg); err != nil || got != id {
		t.Fatal("resume changed the saved identity")
	}
	if err := os.Chmod(filepath.Join(state, "identity.json"), 0644); err != nil {
		t.Fatal(err)
	}
	refuse("unsafe")
}

func TestInventoryOptIn(t *testing.T) {
	for _, args := range [][]string{{"--root", "/tmp/demo", "--docker-inventory"}, {"--docker-inventory", "--root", "/tmp/demo"}} {
		opts, ok := parseOptions(args, "resume")
		if !ok || !opts.inventory || opts.root != "/tmp/demo" {
			t.Fatal("explicit inventory flag rejected")
		}
	}
	opts, ok := parseOptions(nil, "resume")
	if !ok || opts.inventory {
		t.Fatal("implicit Docker opt-in")
	}
	for _, system := range []bool{false, true} {
		for _, docker := range []bool{false, true} {
			handlers := providerHandlers(config.Config{SystemEnabled: system, DockerEnabled: docker}, nil, hostprovider.New("/"))
			n := 0
			if system {
				n += 4
			}
			if docker {
				n++
			}
			if len(handlers) != n || (handlers[compat.Operation{Method: "GET", Path: "/v2/app_management/web/appgrid"}] != nil) != docker ||
				(handlers[compat.Operation{Method: "GET", Path: "/v1/sys/stats/host"}] != nil) != system ||
				(handlers[compat.Operation{Method: "GET", Path: "/v1/sys/version/check"}] != nil) != system ||
				(handlers[compat.Operation{Method: "GET", Path: "/v1/sys/os"}] != nil) != system ||
				(handlers[compat.Operation{Method: "GET", Path: "/v1/sys/utilization"}] != nil) != system {
				t.Fatal("unexpected provider registration")
			}
		}
	}
}

func TestStandaloneControlOptIn(t *testing.T) {
	opts, ok := parseOptions([]string{"--docker-inventory", "--docker-controls", "--root", "/tmp/demo"}, "resume")
	if !ok || !opts.inventory || !opts.controls {
		t.Fatal("explicit control mode rejected")
	}
	for _, args := range [][]string{{"--docker-controls"}, {"--docker-inventory", "--docker-controls", "--docker-controls"}, {"--docker-controls", "--docker-inventory", "all"}} {
		if _, ok := parseOptions(args, "resume"); ok {
			t.Fatalf("accepted %v", args)
		}
	}
	if _, ok := parseOptions([]string{"--code", "-", "--docker-inventory", "--docker-controls"}, "join"); ok {
		t.Fatal("controls during enrollment")
	}
	for _, args := range [][]string{nil, {"--docker-inventory"}} {
		if opts, ok := parseOptions(args, "resume"); !ok || opts.controls {
			t.Fatal("implicit control access")
		}
	}

	choices := []docker.Candidate{{Name: "one", State: "running"}, {Name: "two", State: "exited"}}
	var out bytes.Buffer
	got, err := chooseTargets(strings.NewReader("2 1\nENABLE\n"), &out, choices, false)
	if err != nil || len(got) != 2 || got[0] != choices[1] || got[1] != choices[0] || !strings.Contains(out.String(), "Slot 1 — two") {
		t.Fatal("selection or confirmation mismatch")
	}
	for _, input := range []string{"", "\n", "1\n", "1\nyes\n", "1\nENABLE", "all", "0", "3", "-1", "+1", "01", "1 1", "1 two", strings.Repeat("1", 129)} {
		if !strings.Contains(input, "\n") && input != "" {
			input += "\nENABLE\n"
		}
		if got, err := chooseTargets(strings.NewReader(input), io.Discard, choices, false); err == nil || len(got) > 0 {
			t.Fatal("invalid selection accepted")
		}
	}
	if _, err := chooseTargets(strings.NewReader("1\nENABLE\n"), io.Discard, nil, false); err == nil {
		t.Fatal("empty inventory accepted")
	}
}

func TestPersistentApprovalSeparate(t *testing.T) {
	for _, args := range [][]string{{"--service-controls"}, {"--docker-inventory", "--docker-controls", "--service-controls"}, {"--docker-inventory", "--service-controls", "--service-controls"}} {
		if _, ok := parseOptions(args, "resume"); ok {
			t.Fatal("accepted invalid service options")
		}
	}
	if opts, ok := parseOptions([]string{"--docker-inventory", "--service-controls"}, "resume"); !ok || !opts.service || opts.controls {
		t.Fatal("service options")
	}
	choices := []docker.Candidate{{Name: "worker", State: "running"}}
	for _, tc := range []struct {
		word           string
		persistent, ok bool
	}{{"PERSIST", true, true}, {"ENABLE", true, false}, {"PERSIST", false, false}, {"ENABLE", false, true}} {
		_, err := chooseTargets(strings.NewReader("1\n"+tc.word+"\n"), io.Discard, choices, tc.persistent)
		if (err == nil) != tc.ok {
			t.Fatal("approval crossed mode boundary")
		}
	}
}
