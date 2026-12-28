// Package apt checks local indexes. Only the separately installed helper
// has a transaction executor. Fleet never supplies command arguments.
package apt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const Helper = "/usr/local/sbin/recasaos-agent-apt"
const maxOutput = 2 << 20

var (
	ErrPlan  = errors.New("APT simulation did not produce a safe upgrade plan")
	ErrStale = errors.New("Refresh local APT indexes before checking")
	ErrHost  = errors.New("Requires Debian, Ubuntu or Armbian with APT")
	inst     = regexp.MustCompile(`^Inst ([a-z0-9][a-z0-9+.-]*)(?::([a-z0-9-]+))? \[([0-9][A-Za-z0-9.+:~-]*)\] \(([0-9][A-Za-z0-9.+:~-]*) [^()]*\[([a-z0-9-]+)\]\)(?: \[[^]]*\])?$`)
	summary  = regexp.MustCompile(`^([0-9]+) upgraded, 0 newly installed, 0 to remove and [0-9]+ not upgraded\.$`)
)

// Docker and its runtime stay outside the package action even if the
// local Docker inventory provider is disabled.
func protected(name string) bool {
	return name == "docker" || name == "docker.io" || strings.HasPrefix(name, "docker-") || strings.HasPrefix(name, "moby-") || name == "containerd" || name == "containerd.io" || name == "runc"
}

type Change struct{ Name, Current, Candidate, Arch string }
type Plan []Change

func (p Plan) Digest() string {
	data, _ := json.Marshal(p)
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}
func (c Change) Target() string {
	if c.Arch == "all" {
		return c.Name + "=" + c.Candidate
	}
	return c.Name + ":" + c.Arch + "=" + c.Candidate
}
func (p Plan) Sort() { sort.Slice(p, func(i, j int) bool { return p[i].Target() < p[j].Target() }) }

func parse(raw []byte, filter bool) (Plan, error) {
	var plan Plan
	expected := -1
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if m := summary.FindStringSubmatch(line); m != nil {
			if expected != -1 {
				return nil, ErrPlan
			}
			n, err := strconv.Atoi(m[1])
			if err != nil {
				return nil, ErrPlan
			}
			expected = n
		}
		if strings.HasPrefix(line, "Remv ") || strings.HasPrefix(line, "Purg ") || strings.Contains(line, "not fully installed or removed") {
			return nil, ErrPlan
		}
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		m := inst.FindStringSubmatch(line)
		if m == nil || m[2] != "" && m[2] != m[5] || m[3] == m[4] || len(line) > 2048 {
			return nil, ErrPlan
		}
		c := Change{m[1], m[3], m[4], m[5]}
		k := c.Name + ":" + c.Arch
		if seen[k] {
			return nil, ErrPlan
		}
		seen[k] = true
		if protected(c.Name) {
			if !filter {
				return nil, ErrPlan
			}
			continue
		}
		plan = append(plan, c)
	}
	if expected != len(seen) {
		return nil, ErrPlan
	}
	plan.Sort()
	return plan, nil
}

func SupportedHost(root string) error {
	release, err := os.ReadFile(filepath.Join(root, "etc/os-release"))
	if err != nil {
		return ErrHost
	}
	var id string
	for _, line := range strings.Split(string(release), "\n") {
		if v, ok := strings.CutPrefix(line, "ID="); ok {
			id = strings.Trim(v, "\"'")
		}
	}
	if id != "ubuntu" && id != "debian" && id != "armbian" {
		return ErrHost
	}
	f, err := os.Stat(filepath.Join(root, "usr/bin/apt-get"))
	if err != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0111 == 0 {
		return ErrHost
	}
	return nil
}

func preflight(root string, now time.Time) error {
	if err := SupportedHost(root); err != nil {
		return err
	}
	return FreshIndexes(root, now, 24*time.Hour)
}

func FreshIndexes(root string, now time.Time, limit time.Duration) error {
	stamp, err := os.Lstat(filepath.Join(root, "var/lib/apt/periodic/update-success-stamp"))
	if err != nil || !stamp.Mode().IsRegular() || now.Before(stamp.ModTime()) || now.Sub(stamp.ModTime()) > limit {
		return ErrStale
	}
	return CheckLists(root)
}

func CheckLists(root string) error {
	lists, err := os.ReadDir(filepath.Join(root, "var/lib/apt/lists"))
	if err != nil {
		return ErrStale
	}
	for _, f := range lists {
		if !(strings.HasSuffix(f.Name(), "_Packages") || strings.Contains(f.Name(), "_Packages.")) {
			continue
		}
		if info, e := f.Info(); e == nil && info.Mode().IsRegular() && info.Size() > 0 {
			return nil
		}
	}
	return ErrStale
}

type limitedBuffer struct{ buf bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > maxOutput {
		return 0, ErrPlan
	}
	return b.buf.Write(p)
}

func simulate(ctx context.Context, plan Plan) (Plan, error) {
	args := []string{"-s", "--no-remove", "-o", "Debug::NoLocking=true", "-o", "Dpkg::Use-Pty=0", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache="}
	if len(plan) == 0 {
		args = append(args, "upgrade")
	} else {
		args = append(args, InstallArgs(plan)...)
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/apt-get", args...)
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "DEBIAN_FRONTEND=noninteractive"}
	cmd.WaitDelay = 2 * time.Second
	var out limitedBuffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, ErrPlan
	}
	return parse(out.buf.Bytes(), len(plan) == 0)
}

func InstallArgs(plan Plan) []string {
	a := []string{"install", "--only-upgrade", "--no-install-recommends"}
	for _, c := range plan {
		a = append(a, c.Target())
	}
	return a
}

// Check uses simulation only. Before approval and before installation,
// resolve the exact filtered list again, including dependencies.
func Check(ctx context.Context, exact bool) (Plan, error) {
	if err := preflight("/", time.Now()); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	p, err := simulate(ctx, nil)
	if err != nil || !exact || len(p) == 0 {
		return p, err
	}
	if len(p) > 512 {
		return nil, fmt.Errorf("more than 512 upgrades, review locally")
	}
	second, err := simulate(ctx, p)
	if err != nil || second.Digest() != p.Digest() {
		return nil, ErrPlan
	}
	return p, nil
}
