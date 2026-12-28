package system

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/buildinfo"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/compat"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
)

func put(t *testing.T, root, name, value string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
		t.Fatal(err)
	}
}

func dataFrom(t *testing.T, response fleet.Response) map[string]any {
	t.Helper()
	if response.Status != 200 {
		t.Fatalf("status=%d body=%s", response.Status, response.Body)
	}
	var envelope struct {
		Success int            `json:"success"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	if err := json.Unmarshal(response.Body, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Success != 200 || envelope.Message != "ok" {
		t.Fatalf("envelope=%+v", envelope)
	}
	return envelope.Data
}

func TestHandlersRegisterOnlyConfirmedSystemRoutes(t *testing.T) {
	handlers := New(t.TempDir()).Handlers()
	if len(handlers) != 4 {
		t.Fatalf("registered %d routes, want 4", len(handlers))
	}
	for _, operation := range []compat.Operation{{Method: "GET", Path: "/v1/sys/stats/host"}, {Method: "GET", Path: "/v1/sys/version/check"}, {Method: "GET", Path: "/v1/sys/os"}, {Method: "GET", Path: "/v1/sys/utilization"}} {
		if handlers[operation] == nil {
			t.Errorf("missing handler for %+v", operation)
		}
	}
	for _, path := range []string{"/v1/sys/modules", "/v1/sys/update", "/v1/sys/autoupdate"} {
		if handlers[compat.Operation{Method: "GET", Path: path}] != nil {
			t.Errorf("unexpected handler for %s", path)
		}
	}
}

func TestOSResponseUsesHostReleaseAndArmbianMarker(t *testing.T) {
	root := t.TempDir()
	put(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n")
	put(t, root, "etc/armbian-release", "BOARD=fixture\n")
	response, err := New(root).osHandler(context.Background(), fleet.Request{})
	if err != nil {
		t.Fatal(err)
	}
	data := dataFrom(t, response)
	if data["id"] != "ubuntu" || data["version_id"] != "24.04" || data["codename"] != "noble" || data["pretty_name"] != "Ubuntu 24.04.1 LTS" {
		t.Fatalf("os data=%v", data)
	}
	if data["arch"] != runtime.GOARCH || data["known"] != false || data["variant"] != "armbian" {
		t.Fatalf("os classification=%v", data)
	}
	if data["support"].(map[string]any)["state"] != "unknown" {
		t.Fatalf("support=%v", data["support"])
	}
}

func TestOSUnavailableUsesUnknownWithoutFailure(t *testing.T) {
	response, err := New(t.TempDir()).osHandler(context.Background(), fleet.Request{})
	if err != nil {
		t.Fatal(err)
	}
	data := dataFrom(t, response)
	if data["id"] != "unknown" || data["known"] != false {
		t.Fatalf("os data=%v", data)
	}
}

func TestUtilizationReadsMemoryNetworkDiskAndOptionalSensors(t *testing.T) {
	root := t.TempDir()
	put(t, root, "proc/stat", "cpu 100 0 50 850 0 0 0 0\ncpu0 100 0 50 850 0 0 0 0\n")
	put(t, root, "proc/cpuinfo", "Hardware : Fixture ARM\ncpu MHz : 1800.000\n")
	put(t, root, "proc/meminfo", "MemTotal: 2048 kB\nMemFree: 512 kB\nMemAvailable: 1280 kB\n")
	put(t, root, "proc/net/dev", "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n eth0: 70000 100 0 0 0 0 0 0 30000 50 0 0 0 0 0 0\n lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n")
	put(t, root, "proc/net/route", "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 0100000A 0003 0 0 100 00000000\n")
	put(t, root, "sys/class/net/eth0/operstate", "up\n")
	put(t, root, "sys/class/thermal/thermal_zone0/temp", "42000\n")
	provider := New(root)
	response, err := provider.utilizationHandler(context.Background(), fleet.Request{})
	if err != nil {
		t.Fatal(err)
	}
	data := dataFrom(t, response)
	memory := data["mem"].(map[string]any)
	if memory["total"] != float64(2097152) || memory["available"] != float64(1310720) || memory["used"] != float64(786432) || memory["free"] != float64(524288) || memory["usedPercent"] != 37.5 {
		t.Fatalf("memory=%v", memory)
	}
	network := data["net"].([]any)
	if len(network) != 1 {
		t.Fatalf("network=%v", network)
	}
	iface := network[0].(map[string]any)
	if iface["name"] != "eth0" || iface["bytesSent"] != float64(30000) || iface["bytesRecv"] != float64(70000) || iface["default"] != true || iface["state"] != "up" {
		t.Fatalf("interface=%v", iface)
	}
	cpu := data["cpu"].(map[string]any)
	if cpu["model"] != "Fixture ARM" || cpu["freq"] != 1800.0 || cpu["temperature"] != 42.0 {
		t.Fatalf("cpu=%v", cpu)
	}
	if disk := data["sys_disk"].(map[string]any); disk["size"].(float64) <= 0 {
		t.Fatalf("disk=%v", disk)
	}
}

func TestUtilizationSensorFilesCanBeUnavailable(t *testing.T) {
	data := New(t.TempDir()).memory()
	if data != nil {
		t.Fatalf("memory=%+v, want unavailable", data)
	}
	root := t.TempDir()
	put(t, root, "proc/meminfo", "MemTotal: 1024 kB\nMemFree: 512 kB\n")
	if data := New(root).memory(); data != nil {
		t.Fatalf("memory without MemAvailable=%+v, want unavailable", data)
	}
	if got := New(t.TempDir()).temperature(); got != nil {
		t.Fatalf("temperature=%v, want unavailable", got)
	}
}

func TestCPUPercentUsesIdleDelta(t *testing.T) {
	if got, ok := cpuPercent([]uint64{100, 0, 100, 800}, []uint64{120, 0, 120, 860}); !ok || got != 40 {
		t.Fatalf("cpu percent=%v, want 40", got)
	}
	if got, ok := cpuPercent([]uint64{1, 2}, []uint64{2, 3}); ok || got != 0 {
		t.Fatalf("invalid sample percent=%v", got)
	}
}

func TestFleetAgentVersion(t *testing.T) {
	g, err := compat.New(4<<20, New(t.TempDir()).Handlers())
	if err != nil {
		t.Fatal(err)
	}
	res, err := g.Handle(t.Context(), fleet.Request{Type: "req", ID: "0123456789abcdef", Method: "GET", Path: "/v1/sys/version/check"})
	if err != nil {
		t.Fatal(err)
	}
	data := dataFrom(t, res)
	current, ok := data["current_version"].(string)
	if !ok || "ReCasaOS "+current != "ReCasaOS Agent "+buildinfo.Version() {
		t.Fatalf("unexpected card label %q", current)
	}
	latest, ok := data["version"].(map[string]any)
	if len(data) != 3 || !ok || len(latest) != 0 || data["need_update"] != false {
		t.Fatalf("unexpected update information: %#v", data)
	}
}
