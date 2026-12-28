package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/compat"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/providers/storage"
	hostprovider "github.com/ReCasaOS/ReCasaOS-Agent/internal/providers/system"
)

func TestStorageCommandBoundary(t *testing.T) {
	for _, args := range [][]string{{"storage", "--root", "/tmp/PRIVATE"}, {"storage", "/dev/PRIVATE"}, {"storage", "--smart", "--smart"}, {"storage", "--json", "--json"}, {"storage", "--format"}, {"resume", "--smart"}, {"join", "--storage"}} {
		var out, errOut bytes.Buffer
		if run(args, nil, &out, &errOut) != 2 || out.Len() != 0 || strings.Contains(errOut.String(), "PRIVATE") {
			t.Fatal("unsafe argument handling")
		}
	}
	g, err := compat.New(4<<20, providerHandlers(config.Config{SystemEnabled: true, DockerEnabled: true}, nil, hostprovider.New("/")))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/sys/storage", "/v1/sys/disks", "/v2/local_storage/disks", "/storage"} {
		res, err := g.Handle(t.Context(), fleet.Request{Type: "req", ID: "0123456789abcdef", Method: "GET", Path: path})
		if err != nil || res.Status != 403 {
			t.Fatalf("unexpected storage relay response %d", res.Status)
		}
	}
}

func TestStorageFormats(t *testing.T) {
	n, zero := uint64(1<<30), uint64(0)
	devices := []storage.Device{{Name: "sda1", Parent: "sda", Type: "part", Size: &n, Available: &zero, Mounts: []string{"/", "/mnt/a\t\n\x1b[2J"}}}
	var b bytes.Buffer
	if err := writeStorage(&b, devices, false); err != nil || !strings.Contains(b.String(), "1.0 GiB") || !strings.Contains(b.String(), "0 B") || strings.ContainsAny(b.String(), "\x1b\t") || strings.Count(b.String(), "\n") != 2 {
		t.Fatal("unsafe or inaccurate output")
	}
	b.Reset()
	if err := writeStorage(&b, devices, true); err != nil || !json.Valid(b.Bytes()) || !strings.Contains(b.String(), `"used_bytes":null`) || !strings.Contains(b.String(), `"available_bytes":0`) {
		t.Fatal("JSON output")
	}
	if err := writeStorage(io.Discard, []storage.Device{}, false); err != nil {
		t.Fatal(err)
	}
}
