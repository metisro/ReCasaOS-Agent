package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const sample = `{"blockdevices":[
 {"kname":"mmcblk0","type":"disk","size":16000000000,"mountpoints":[null],"serial":"PRIVATE"},
 {"kname":"mmcblk0p1","pkname":"mmcblk0","type":"part","size":"15320000000","fstype":"ext4","mountpoints":["/","/mnt/other volume"],"fssize":"14500000000","fsused":12345,"fsavail":0},
 {"kname":"sda","type":"disk","size":1099511627776,"fstype":"ext4","mountpoints":[null]},
 {"kname":"nvme0n1","type":"disk","size":1000},
 {"kname":"sdb","type":"part","fstype":"swap","mountpoints":["[SWAP]"]}
]}`

func TestLocalSnapshot(t *testing.T) {
	for _, smart := range []bool{false, true} {
		calls := 0
		run := func(ctx context.Context, max int, path string, args ...string) ([]byte, int, error) {
			calls++
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > 5*time.Second {
				t.Fatal("unbounded command")
			}
			if calls == 1 {
				if path != "/usr/bin/lsblk" || !slices.Equal(args, []string{"--json", "--bytes", "--list", "--exclude", "7", "--output", "KNAME,PKNAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS,FSSIZE,FSUSED,FSAVAIL"}) || max != 1<<20 {
					t.Fatal("inventory arguments")
				}
				return []byte(sample), 0, nil
			}
			if !smart || path != "/usr/sbin/smartctl" || max != 65536 || time.Until(deadline) > 2*time.Second {
				t.Fatal("unexpected health probe")
			}
			switch strings.Join(args, " ") {
			case "--json --health --nocheck=standby /dev/sda":
				return []byte(`{"smart_status":{"passed":true},"serial_number":"PRIVATE"}`), 0, nil
			case "--json --health /dev/nvme0n1":
				return []byte(`{"smart_status":{"passed":false}}`), 8, nil
			}
			t.Fatal("unexpected probe target")
			return nil, 0, nil
		}
		rows, err := collect(t.Context(), smart, run)
		if err != nil || len(rows) != 5 {
			t.Fatal("inventory", err)
		}
		root := rows[1]
		if root.Parent != "mmcblk0" || root.Filesystem != "ext4" || *root.Size != 15320000000 || *root.Total != 14500000000 || *root.Used != 12345 || *root.Available != 0 || !slices.Equal(root.Mounts, []string{"/", "/mnt/other volume"}) {
			t.Fatal("root details")
		}
		if rows[2].Available != nil || len(rows[2].Mounts) != 0 || len(rows[4].Mounts) != 0 {
			t.Fatal("missing data")
		}
		if smart && (calls != 3 || rows[0].SMART != "unsupported" || rows[2].SMART != "passed" || rows[3].SMART != "failed" || rows[4].SMART != "") {
			t.Fatal("health mapping")
		}
		data, err := json.Marshal(rows)
		if err != nil || strings.Contains(string(data), "PRIVATE") || (!smart && (calls != 1 || strings.Contains(string(data), "smart"))) {
			t.Fatal("unexpected disclosure or health probe")
		}
	}
}

func TestHealthFallback(t *testing.T) {
	const pass = `{"smart_status":{"passed":true}}`
	for _, tt := range []struct {
		body string
		code int
		err  error
		want string
	}{
		{"", 0, os.ErrNotExist, "missing-tool"},
		{pass, 0, context.DeadlineExceeded, "unavailable"},
		{pass, 0, os.ErrPermission, "unavailable"},
		{pass, 2, nil, "unavailable"},
		{pass, 4, nil, "unavailable"},
		{pass, 8, nil, "failed"},
		{"{}", 0, nil, "unavailable"},
		{"PRIVATE", 1, nil, "unavailable"},
	} {
		got := health(t.Context(), "sda", func(context.Context, int, string, ...string) ([]byte, int, error) {
			return []byte(tt.body), tt.code, tt.err
		})
		if got != tt.want {
			t.Errorf("got %q, want %q", got, tt.want)
		}
	}
}

func TestInventoryFailures(t *testing.T) {
	for _, bad := range []string{"PRIVATE", "null", "{}", `{"blockdevices":null}`, strings.Replace(sample, "sda", "../sda", 1), strings.Replace(sample, "sda", "mmcblk0", 1),
		`{"blockdevices":[` + strings.Repeat("{},", maxDevices) + `{}]}`} {
		if _, err := decode([]byte(bad)); !errors.Is(err, errInvalid) {
			t.Fatal("accepted invalid inventory")
		}
	}
	for _, err := range []error{os.ErrNotExist, os.ErrPermission, context.DeadlineExceeded, nil} {
		_, got := collect(t.Context(), true, func(context.Context, int, string, ...string) ([]byte, int, error) { return []byte("PRIVATE"), 1, err })
		if !errors.Is(got, errInventory) {
			t.Fatal("missing failure")
		}
	}
	empty, err := decode([]byte(`{"blockdevices":[]}`))
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatal("valid empty list")
	}
	rows, err := decode([]byte(`{"blockdevices":[{"type":"part","kname":"sda1","size":-1,"fssize":1,"fsused":2,"fsavail":0}]}`))
	if err != nil || rows[0].Size != nil || rows[0].Used != nil || rows[0].Total != nil {
		t.Fatal("invalid capacity")
	}
}

func TestProbeBounds(t *testing.T) {
	var disks []string
	for i := 0; i < maxProbes+2; i++ {
		disks = append(disks, fmt.Sprintf(`{"kname":"sd%c","type":"disk"}`, 'a'+i))
	}
	disks = append(disks, `{"kname":"sda;echo","type":"disk"}`)
	probes := 0
	run := func(_ context.Context, _ int, tool string, _ ...string) ([]byte, int, error) {
		if tool == lsblk {
			return []byte(`{"blockdevices":[` + strings.Join(disks, ",") + `]}`), 0, nil
		}
		probes++
		return nil, 0, os.ErrPermission
	}
	rows, err := collect(t.Context(), true, run)
	if err != nil || probes != maxProbes || rows[maxProbes].SMART != "skipped" || rows[len(rows)-1].SMART != "unsupported" {
		t.Fatal("device bound")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	probes = 0
	rows, err = collect(ctx, true, run)
	if err != nil || probes != 0 || rows[0].SMART != "skipped" {
		t.Fatal("cancelled probes")
	}
}

func TestBoundedOutput(t *testing.T) {
	w := boundedOutput{limit: 3}
	if _, err := w.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("x")); !errors.Is(err, errInvalid) || !w.overflow || w.buf.Len() != 3 {
		t.Fatal("overflow")
	}
}

// Exercise the actual subprocess boundary without probing a disk on the test host.
func TestToolProcess(t *testing.T) {
	if len(os.Args) >= 2 && os.Args[len(os.Args)-2] == "--fixture" {
		switch os.Args[len(os.Args)-1] {
		case "status":
			fmt.Fprint(os.Stderr, "PRIVATE")
			fmt.Fprint(os.Stdout, "result")
			os.Exit(8)
		case "overflow":
			fmt.Fprint(os.Stdout, strings.Repeat("x", 8192))
			os.Exit(0)
		case "timeout":
			time.Sleep(10 * time.Second)
			os.Exit(1)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(ctx context.Context, mode string) ([]byte, int, error) {
		return execute(ctx, 128, exe, "-test.run=^TestToolProcess$", "--", "--fixture", mode)
	}
	out, code, err := run(t.Context(), "status")
	if err != nil || code != 8 || string(out) != "result" {
		t.Fatal("exit status or stream handling")
	}
	if out, _, err = run(t.Context(), "overflow"); !errors.Is(err, errInvalid) || len(out) > 0 {
		t.Fatal("large process output")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, _, err = run(ctx, "timeout"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("timeout")
	}
}

// A multi-mounted root and a RAM-backed log volume can coexist. An
// absent filesystem type does not invalidate capacity measurements.
func TestMixedMMCAndZRAMInventory(t *testing.T) {
	const input = `{"blockdevices":[
		{"kname":"mmcblk0p2","type":"part","fstype":"ext4","mountpoints":["/mnt/secondary","/"],"fssize":12000000000},
		{"kname":"zram0","type":"disk","fstype":null,"mountpoints":["/mnt/logs"],"fssize":48000000,"fsused":20000000,"fsavail":22000000},
		{"kname":"zram1","type":"disk","size":0,"mountpoints":[null]}
	]}`
	rows, err := decode([]byte(input))
	if err != nil || len(rows) != 3 {
		t.Fatalf("unexpected device count %d or error %v", len(rows), err)
	}
	root, logs, empty := rows[0], rows[1], rows[2]
	if !slices.Equal(root.Mounts, []string{"/mnt/secondary", "/"}) || root.Total == nil || *root.Total != 12000000000 {
		t.Fatal("expected one root filesystem with both mount paths")
	}
	if logs.Filesystem != "" || logs.Total == nil || *logs.Total != 48000000 ||
		logs.Used == nil || *logs.Used != 20000000 || logs.Available == nil || *logs.Available != 22000000 {
		t.Fatal("missing filesystem type should preserve measured capacity")
	}
	if empty.Size == nil || *empty.Size != 0 || empty.Total != nil || len(empty.Mounts) != 0 {
		t.Fatal("expected a zero-sized block device with no filesystem measurements")
	}
}
