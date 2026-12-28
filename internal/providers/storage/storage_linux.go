// Package storage provides a one-shot, local-only block device inventory.
// It has no Fleet handlers and never reads the agent's enrollment state.
package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	lsblk      = "/usr/bin/lsblk"
	smartctl   = "/usr/sbin/smartctl"
	columns    = "KNAME,PKNAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS,FSSIZE,FSUSED,FSAVAIL"
	maxDevices = 1024
	maxProbes  = 8
)

var (
	errInventory = errors.New("cannot read block inventory with /usr/bin/lsblk")
	errInvalid   = errors.New("invalid or oversized block inventory")
	smartDisk    = regexp.MustCompile(`^(sd[a-z]+|hd[a-z]+|nvme[0-9]+n[0-9]+)$`)
)

// Byte counts are nullable. A missing measurement is different from zero.
type Device struct {
	Name       string   `json:"name"`
	Parent     string   `json:"parent,omitempty"`
	Type       string   `json:"type"`
	Size       *uint64  `json:"size_bytes"`
	Filesystem string   `json:"filesystem,omitempty"`
	Mounts     []string `json:"mounts"`
	Total      *uint64  `json:"filesystem_bytes"`
	Used       *uint64  `json:"used_bytes"`
	Available  *uint64  `json:"available_bytes"`
	SMART      string   `json:"smart,omitempty"`
}

type block struct {
	KName, PKName, Type, FSType   string
	Mountpoints                   []string
	Size, FSSize, FSUsed, FSAvail json.Number
}

func byteCount(n json.Number) *uint64 {
	v, err := strconv.ParseUint(n.String(), 10, 64)
	if err != nil {
		return nil
	}
	return &v
}

func decode(raw []byte) ([]Device, error) {
	var list struct{ Blockdevices []block }
	if json.Unmarshal(raw, &list) != nil || list.Blockdevices == nil || len(list.Blockdevices) > maxDevices {
		return nil, errInvalid
	}
	out := make([]Device, 0, len(list.Blockdevices))
	seen := make(map[string]bool)
	for _, b := range list.Blockdevices {
		if b.KName == "" || len(b.KName) > 255 || b.Type == "" || seen[b.KName] ||
			strings.ContainsAny(b.KName, "/\x00") || b.KName == "." || b.KName == ".." {
			return nil, errInvalid
		}
		seen[b.KName] = true
		d := Device{Name: b.KName, Parent: b.PKName, Type: b.Type, Size: byteCount(b.Size),
			Filesystem: b.FSType, Mounts: []string{}, Total: byteCount(b.FSSize),
			Used: byteCount(b.FSUsed), Available: byteCount(b.FSAvail)}
		for _, path := range b.Mountpoints {
			// lsblk uses null for an unmounted volume and [SWAP] for swap.
			if strings.HasPrefix(path, "/") {
				d.Mounts = append(d.Mounts, path)
			}
		}
		if d.Total != nil && ((d.Used != nil && *d.Used > *d.Total) || (d.Available != nil && *d.Available > *d.Total)) {
			d.Total, d.Used, d.Available = nil, nil, nil
		}
		out = append(out, d)
	}
	return out, nil
}

// Avoid buffering arbitrary tool output or returning its stderr.
type boundedOutput struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (w *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > w.limit-w.buf.Len() {
		w.overflow = true
		return 0, errInvalid
	}
	return w.buf.Write(p)
}

type command func(context.Context, int, string, ...string) ([]byte, int, error)

func execute(ctx context.Context, limit int, binary string, args ...string) ([]byte, int, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin"}
	cmd.Dir = "/"
	cmd.WaitDelay = 250 * time.Millisecond
	out := &boundedOutput{limit: limit}
	cmd.Stdout = out
	err := cmd.Run()
	if out.overflow {
		return nil, -1, errInvalid
	}
	if ctx.Err() != nil {
		return nil, -1, ctx.Err()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() >= 0 {
		return out.buf.Bytes(), exit.ExitCode(), nil
	}
	return out.buf.Bytes(), 0, err
}

func Snapshot(ctx context.Context, smart bool) ([]Device, error) {
	return collect(ctx, smart, execute)
}

func collect(ctx context.Context, smart bool, run command) ([]Device, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	listCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	raw, code, err := run(listCtx, 1<<20, lsblk, "--json", "--bytes", "--list", "--exclude", "7", "--output", columns)
	stop()
	if err != nil || code != 0 {
		return nil, errInventory
	}
	devices, err := decode(raw)
	if err != nil || !smart {
		return devices, err
	}
	probes := 0
	for i := range devices {
		d := &devices[i]
		if d.Type != "disk" {
			continue
		}
		switch {
		case !smartDisk.MatchString(d.Name):
			d.SMART = "unsupported"
		case probes >= maxProbes || ctx.Err() != nil:
			d.SMART = "skipped"
		default:
			probes++
			d.SMART = health(ctx, d.Name, run)
		}
	}
	return devices, nil
}

// Only the fixed health query on a validated whole-disk name is possible.
// The SMART exit code is a bitmask. Never treat command failure as a pass.
func health(ctx context.Context, name string, run command) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	args := []string{"--json", "--health"}
	if !strings.HasPrefix(name, "nvme") {
		args = append(args, "--nocheck=standby")
	}
	raw, code, err := run(ctx, 64<<10, smartctl, append(args, "/dev/"+name)...)
	if errors.Is(err, os.ErrNotExist) {
		return "missing-tool"
	}
	var data struct {
		Status struct {
			Passed *bool `json:"passed"`
		} `json:"smart_status"`
	}
	if err != nil || json.Unmarshal(raw, &data) != nil || data.Status.Passed == nil {
		return "unavailable"
	}
	if !*data.Status.Passed || code&8 != 0 {
		return "failed"
	}
	if code != 0 {
		return "unavailable"
	}
	return "passed"
}
