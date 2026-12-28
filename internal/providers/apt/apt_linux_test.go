package apt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/compat"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

const sim = "2 upgraded, 0 newly installed, 0 to remove and 4 not upgraded.\nInst zlib:arm64 [1:2.0] (1:2.1-1 Ubuntu:24.04/noble [arm64])\nInst data [1] (2 Debian:stable [all])\n"

func TestParse(t *testing.T) {
	p, err := parse([]byte(sim), false)
	if err != nil || len(p) != 2 || p[0].Target() != "data=2" || p[1].Target() != "zlib:arm64=1:2.1-1" {
		t.Fatal(p, err)
	}
	for _, name := range []string{"docker-ce", "docker-compose-plugin", "docker.io", "containerd", "containerd.io", "runc", "moby-engine"} {
		s := []byte(strings.Replace(sim, "zlib", name, 1))
		if p, err := parse(s, true); err != nil || len(p) != 1 || p[0].Name != "data" {
			t.Fatal(name)
		}
		if _, err := parse(s, false); err == nil {
			t.Fatal("second plan included", name)
		}
	}
	for _, s := range []string{"", sim + "Remv data [1]", sim + sim, strings.Replace(sim, "data", "-o", 1), strings.Replace(sim, " [1]", "", 1), strings.Replace(sim, "(2 ", "(2; ", 1), strings.Replace(sim, "2 upgraded", "0 upgraded", 1), strings.Replace(sim, "0 newly", "1 newly", 1), strings.Replace(sim, ":arm64", ":amd64", 1), sim + "1 not fully installed or removed."} {
		if _, err := parse([]byte(s), true); err == nil {
			t.Fatalf("bad plan accepted %q", s)
		}
	}
	var buf limitedBuffer
	if _, err := buf.Write(make([]byte, maxOutput+1)); err == nil {
		t.Fatal("output limit")
	}
}

func TestIndexAge(t *testing.T) {
	dir := t.TempDir()
	write := func(path, value string) string {
		f := filepath.Join(dir, path)
		if os.MkdirAll(filepath.Dir(f), 0700) != nil || os.WriteFile(f, []byte(value), 0700) != nil {
			t.Fatal(path)
		}
		return f
	}
	now := time.Now()
	write("etc/os-release", "ID=fedora\n")
	write("usr/bin/apt-get", "fixture")
	if preflight(dir, now) != ErrHost {
		t.Fatal("wrong OS")
	}
	write("etc/os-release", "ID=ubuntu\n")
	stamp := write("var/lib/apt/periodic/update-success-stamp", "")
	if err := os.Chtimes(stamp, now, now); err != nil {
		t.Fatal(err)
	}
	if preflight(dir, now) != ErrStale {
		t.Fatal("empty indexes")
	}
	write("var/lib/apt/lists/local_binary-arm64_Packages.lz4", "test")
	for _, id := range []string{"ubuntu", "debian", "armbian"} {
		write("etc/os-release", "ID=\""+id+"\"\n")
		if preflight(dir, now.Add(time.Hour)) != nil || preflight(dir, now.Add(25*time.Hour)) != ErrStale || preflight(dir, now.Add(-time.Hour)) != ErrStale {
			t.Fatal(id)
		}
	}
}

func fixture(t *testing.T) Member {
	m := Member{Store: config.Store{Root: t.TempDir()}, ID: config.Identity{MasterURL: "https://master.example.invalid", BoxID: "0123456789abcdef", Key: security.NewSecret(strings.Repeat("a", 64))}}
	if os.Chmod(m.Store.Root, 0700) != nil || m.Store.Init() != nil || m.Store.SaveIdentity(config.Config{}, m.ID) != nil {
		t.Fatal("fixture setup")
	}
	return m
}
func read(t *testing.T, m Member) State {
	t.Helper()
	s, err := m.Load()
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func approve(t *testing.T, m Member) State {
	t.Helper()
	if m.Set(read(t, m), "enable", nil) != nil {
		t.Fatal("enable")
	}
	p, _ := parse([]byte(sim), false)
	if m.Set(read(t, m), "approve", p) != nil {
		t.Fatal("approve")
	}
	s := read(t, m)
	if !s.Ready(time.Now()) || s.Ready(s.Approved.Add(ApprovalLife)) || s.Ready(s.Approved.Add(-1)) {
		t.Fatal("bad expiry")
	}
	return s
}
func TestApprovalRaceAndRevocation(t *testing.T) {
	m := fixture(t)
	s := approve(t, m)
	if m.Set(s, "cancel", nil) != nil {
		t.Fatal("cancel")
	}
	next := approve(t, m)
	if _, err := m.Claim(s.Job); err == nil {
		t.Fatal("reused old approval")
	}
	var claims atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := m.Claim(next.Job); err == nil {
				claims.Add(1)
			}
		})
	}
	wg.Wait()
	if claims.Load() != 1 || !read(t, m).Busy() || m.Set(read(t, m), "disable", nil) == nil {
		t.Fatal("claim or active change")
	}
	if m.Store.RemoveIdentity() != nil {
		t.Fatal("leave")
	}
	if _, err := os.Stat(filepath.Join(m.Store.Root, "var/lib/recasaos-agent/apt.state")); !os.IsNotExist(err) {
		t.Fatal("approval retained")
	}
}
func TestPrivateBoundRecord(t *testing.T) {
	m := fixture(t)
	approve(t, m)
	path := filepath.Join(m.Store.Root, "var/lib/recasaos-agent/apt.state")
	if info, e := os.Stat(path); e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("not private")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Load(); err == nil {
		t.Fatal("unsafe record")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	m.ID.Key = security.NewSecret(strings.Repeat("b", 64))
	if m.Store.SaveIdentity(config.Config{}, m.ID) != nil {
		t.Fatal("identity replacement")
	}
	if _, err := m.Load(); err == nil {
		t.Fatal("wrong enrollment")
	}
}

func TestFleet(t *testing.T) {
	m := fixture(t)
	var logs bytes.Buffer
	calls, checks := 0, 0
	p := &provider{member: m, audit: log.New(&logs, "", 0)}
	p.inspect = func(context.Context, bool) (Plan, error) { checks++; return parse([]byte(sim), true) }
	p.launch = func(ctx context.Context, job string) error { calls++; _, err := m.Claim(job); return err }
	g, err := compat.New(4<<20, p.handlers())
	if err != nil {
		t.Fatal(err)
	}
	ask := func(method, path, q, body string, want int) string {
		t.Helper()
		res, e := g.Handle(t.Context(), fleet.Request{Type: "req", ID: "0123456789abcdef", Method: method, Path: path, Query: q, Body: []byte(body)})
		if e != nil || res.Status != want || !json.Valid(res.Body) || bytes.Contains(res.Body, []byte("zlib")) || bytes.Contains(res.Body, []byte("private")) {
			t.Fatalf("bad response: %v %d %s", e, res.Status, res.Body)
		}
		return string(res.Body)
	}
	const update = packages + "/update"
	const statusPath = update + "/status"
	if !strings.Contains(ask("GET", packages, "", "", 200), `"supported":false`) {
		t.Fatal("disabled")
	}
	ask("POST", update, "", "", 501)
	ask("POST", "/v1/sys/update", "", "", 501)
	ask("GET", statusPath, "", "", 200)
	s := approve(t, m)
	ask("GET", packages, "refresh=1", "", 400)
	ask("POST", update, "", "{}", 400)
	ask("POST", update, "name=private", "", 400)
	ask("GET", statusPath, "", "x", 400)
	if checks != 0 || calls != 0 {
		t.Fatal("unexpected execution")
	}
	if !strings.Contains(ask("GET", packages, "", "", 200), `"count":2`) {
		t.Fatal("count")
	}
	ask("GET", packages, "", "", 409)
	if !strings.Contains(ask("POST", update, "", "", 200), `"state":"running"`) {
		t.Fatal("start")
	}
	ask("POST", update, "", "", 409)
	ask("GET", packages, "", "", 409)
	current := read(t, m)
	for _, phase := range []string{"finalizing", "succeeded"} {
		if m.Transition(&current, phase, "") != nil || !strings.Contains(ask("GET", statusPath, "", "", 200), `"state":"`+phase+`"`) {
			t.Fatal(phase)
		}
	}
	ask("POST", update, "", "", 409)
	if checks != 1 || calls != 1 || strings.Contains(logs.String(), s.Job) {
		t.Fatal("replay or disclosure")
	}
	for _, e := range []error{ErrHost, ErrStale, errors.New("private")} {
		p.lastCheck = time.Time{}
		p.inspect = func(context.Context, bool) (Plan, error) { return nil, e }
		if e == ErrHost || e == ErrStale {
			if !strings.Contains(ask("GET", packages, "", "", 200), `"supported":false`) {
				t.Fatal("unavailable")
			}
		} else {
			ask("GET", packages, "", "", 500)
		}
	}
}
