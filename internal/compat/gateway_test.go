package compat

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
)

func request(method, path string) fleet.Request {
	return fleet.Request{Type: "req", ID: "0123456789abcdef", Method: method, Path: path}
}

func TestReleaseRouteTableMatchesFixture(t *testing.T) {
	data, err := os.ReadFile("../../testdata/fleet/routes.json")
	if err != nil {
		t.Fatal("route fixture unavailable")
	}
	var fixture []struct {
		Method  string `json:"method"`
		Path    string `json:"path"`
		Timeout int    `json:"timeout_seconds"`
	}
	if json.Unmarshal(data, &fixture) != nil || len(fixture) != len(releaseRoutes) || len(fixture) != 42 {
		t.Fatal("route fixture and local table differ in size")
	}
	gateway, err := New(4<<20, nil)
	if err != nil {
		t.Fatal("gateway creation failed")
	}
	for i, entry := range fixture {
		rule := releaseRoutes[i]
		if rule.Method != entry.Method || rule.Path != entry.Path || int(rule.timeout/time.Second) != entry.Timeout {
			t.Errorf("release route %d differs from fixture", i)
			continue
		}
		path := strings.ReplaceAll(entry.Path, "{id}", "box-1")
		path = strings.ReplaceAll(path, "{action}", "start")
		response, err := gateway.Handle(context.Background(), request(entry.Method, path))
		want := http.StatusNotImplemented
		if entry.Method == "GET" && path == "/v2/virt_management/vms" {
			want = http.StatusNotFound
		}
		if err != nil || response.Status != want || !json.Valid(response.Body) {
			t.Errorf("allowlisted route %s %s returned %d, want JSON %d", entry.Method, path, response.Status, want)
		}
		if got := gateway.IsSlow(request(entry.Method, path)); got != (entry.Timeout == 300) {
			t.Errorf("slow-route classification differs for %s %s", entry.Method, path)
		}
	}
}

func TestMissingVMProvider(t *testing.T) {
	data, err := os.ReadFile("../../testdata/api/overview.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		VMs struct {
			Method, Path string
			Status       int
			Body         map[string]string
		}
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	vm := fixture.VMs
	req := request(vm.Method, vm.Path)
	g, _ := New(1024, nil)
	res, err := g.Handle(t.Context(), req)
	want, _ := json.Marshal(vm.Body)
	if err != nil || res.Status != vm.Status || res.Headers["Content-Type"] != "application/json" || string(res.Body) != string(want) {
		t.Fatal("absent VM provider must match the Overview fixture")
	}
	invalid := req
	invalid.Query = "bad=%"
	if res, _ := g.Handle(t.Context(), invalid); res.Status != http.StatusBadRequest {
		t.Fatal("VM absence masked a malformed request")
	}
	g, err = New(1024, map[Operation]Handler{
		{Method: vm.Method, Path: vm.Path}: HandlerFunc(func(context.Context, fleet.Request) (fleet.Response, error) {
			return jsonResponse(http.StatusServiceUnavailable, "temporary failure", 1024), nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := g.Handle(t.Context(), req); res.Status != http.StatusServiceUnavailable {
		t.Fatal("registered VM provider failure was masked")
	}
}

func TestDeniedAndUnsafeRoutes(t *testing.T) {
	gateway, _ := New(1024, nil)
	for _, candidate := range []fleet.Request{
		request("DELETE", "/v1/sys/os"),
		request("get", "/v1/sys/os"),
		request("POST", "/v1/sys/os"),
		request("GET", "/v1/sys/os/"),
		request("GET", "/v1/sys/unknown"),
		request("GET", "/v2/app_management/compose/../status"),
		request("GET", "/v2/app_management/compose/%2e%2e/status"),
		request("GET", "/v2/app_management/compose/%2Fetc/containers"),
		request("GET", "/v1/sys//os"),
		request("GET", "/v1/sys/os?x=1"),
		request("GET", "/v1/sys/os#fragment"),
		request("GET", "/v1/sys/os\\extra"),
		request("GET", "/v2/virt_management/vms/vm-1/console"),
		request("GET", "/v2/app_management/compose/has space/containers"),
	} {
		response, err := gateway.Handle(context.Background(), candidate)
		if err != nil || response.Status != http.StatusForbidden {
			t.Errorf("unsafe or unlisted route was accepted: %q", candidate.Path)
		}
		if !json.Valid(response.Body) {
			t.Error("route rejection lacks a JSON message")
		}
	}
}

func TestPathControlsAndDynamicIdentifiers(t *testing.T) {
	gateway, _ := New(1024, nil)
	for _, path := range []string{
		"/v1/sys/os\x00", "/v1/sys/os\x1f", "/v1/sys/os\x7f",
		"/v1/sys/os\u0085", "/v1/sys/os%00", "/v2/app_management/compose/-bad/containers",
		"/v2/app_management/compose/.hidden/containers", "/v2/app_management/compose/..hidden/containers",
	} {
		if response, _ := gateway.Handle(context.Background(), request("GET", path)); response.Status != http.StatusForbidden {
			t.Errorf("unsafe path accepted: %q", path)
		}
	}
	for _, action := range []string{"start", "shutdown", "reboot", "force-off"} {
		response, err := gateway.Handle(context.Background(), request("POST", "/v2/virt_management/vms/vm-1/"+action))
		if err != nil || response.Status != http.StatusNotImplemented {
			t.Errorf("valid VM action did not match allowlist: %s", action)
		}
	}
}

func TestQueryAndHeaderSanitization(t *testing.T) {
	var received fleet.Request
	operation := Operation{Method: "GET", Path: "/v1/sys/os"}
	gateway, err := New(1024, map[Operation]Handler{
		operation: HandlerFunc(func(_ context.Context, req fleet.Request) (fleet.Response, error) {
			received = req
			return fleet.Response{Status: http.StatusOK, Headers: map[string]string{"Content-Type": "application/json"}, Body: []byte(`{"success":200,"message":"ok","data":{"pretty_name":"Armbian"}}`)}, nil
		}),
	})
	if err != nil {
		t.Fatal("valid handler registration rejected")
	}
	req := request("GET", "/v1/sys/os")
	req.Query = "token=private&x=a%20b&%74oken=second"
	req.Headers = map[string]string{"accept": "application/json", "Content-Type": "application/json; charset=utf-8"}
	response, err := gateway.Handle(context.Background(), req)
	if err != nil || response.Status != http.StatusOK || string(response.Body) != `{"success":200,"message":"ok","data":{"pretty_name":"Armbian"}}` {
		t.Fatal("provider response envelope was altered")
	}
	if received.Query != "x=a+b" || received.Headers["Accept"] != "application/json" || received.Headers["Content-Type"] != "application/json; charset=utf-8" {
		t.Fatal("sanitized request did not reach the handler")
	}
	if strings.Contains(received.Query, "private") || received.Headers["Authorization"] != "" || received.Headers["Cookie"] != "" {
		t.Fatal("credential-bearing input reached the handler")
	}
}

func TestMalformedQueryHeadersAndBodyRejected(t *testing.T) {
	calls := 0
	gateway, _ := New(128, map[Operation]Handler{
		{Method: "POST", Path: "/v1/sys/update"}: HandlerFunc(func(context.Context, fleet.Request) (fleet.Response, error) {
			calls++
			return fleet.Response{Status: http.StatusOK}, nil
		}),
	})
	bad := []struct {
		request fleet.Request
		status  int
	}{
		{func() fleet.Request { r := request("POST", "/v1/sys/update"); r.Op = "unexpected"; return r }(), http.StatusBadRequest},
		{func() fleet.Request { r := request("POST", "/v1/sys/update"); r.Query = "x=%ZZ"; return r }(), http.StatusBadRequest},
		{func() fleet.Request { r := request("POST", "/v1/sys/update"); r.Query = "x=%0A"; return r }(), http.StatusBadRequest},
		{func() fleet.Request { r := request("POST", "/v1/sys/update"); r.Query = "%00key=value"; return r }(), http.StatusBadRequest},
		{func() fleet.Request { r := request("POST", "/v1/sys/update"); r.Query = "x=%ff"; return r }(), http.StatusBadRequest},
		{func() fleet.Request { r := request("POST", "/v1/sys/update"); r.Query = "x=a;b=c"; return r }(), http.StatusBadRequest},
		{func() fleet.Request {
			r := request("POST", "/v1/sys/update")
			r.Headers = map[string]string{"Authorization": "secret"}
			return r
		}(), http.StatusBadRequest},
		{func() fleet.Request {
			r := request("POST", "/v1/sys/update")
			r.Headers = map[string]string{"Cookie": "secret"}
			return r
		}(), http.StatusBadRequest},
		{func() fleet.Request {
			r := request("POST", "/v1/sys/update")
			r.Headers = map[string]string{"Content-Type": "not a media type"}
			return r
		}(), http.StatusBadRequest},
		{func() fleet.Request {
			r := request("POST", "/v1/sys/update")
			r.Headers = map[string]string{"Accept": "application/json\r\nAuthorization: secret"}
			return r
		}(), http.StatusBadRequest},
		{func() fleet.Request {
			r := request("POST", "/v1/sys/update")
			r.Body = fleet.RequestBody(strings.Repeat("x", 129))
			return r
		}(), http.StatusRequestEntityTooLarge},
		{func() fleet.Request { r := request("POST", "/v1/sys/update"); r.ID = "bad"; return r }(), http.StatusBadRequest},
		{func() fleet.Request { r := request("POST", "/v1/sys/update"); r.Type = "ctl"; return r }(), http.StatusBadRequest},
	}
	for _, test := range bad {
		response, err := gateway.Handle(context.Background(), test.request)
		if err != nil || response.Status != test.status || !json.Valid(response.Body) {
			t.Errorf("bad request got status %d, wanted %d", response.Status, test.status)
		}
	}
	if calls != 0 {
		t.Fatal("invalid request reached a provider")
	}
}

func TestHandlerFailuresAndRegistration(t *testing.T) {
	if _, err := New(1024, map[Operation]Handler{{Method: "DELETE", Path: "/v1/sys/os"}: HandlerFunc(func(context.Context, fleet.Request) (fleet.Response, error) { return fleet.Response{}, nil })}); err == nil {
		t.Fatal("unallowlisted handler registration accepted")
	}
	if _, err := New(0, nil); err == nil {
		t.Fatal("invalid body limit accepted")
	}
	for _, handler := range []Handler{
		HandlerFunc(func(context.Context, fleet.Request) (fleet.Response, error) {
			return fleet.Response{}, errors.New("secret internal provider error")
		}),
		HandlerFunc(func(context.Context, fleet.Request) (fleet.Response, error) {
			return fleet.Response{Status: 200, Body: []byte(strings.Repeat("x", 129))}, nil
		}),
		HandlerFunc(func(context.Context, fleet.Request) (fleet.Response, error) {
			return fleet.Response{Status: 200, Headers: map[string]string{"Content-Type": "text/plain\r\nX-Leak: yes"}}, nil
		}),
	} {
		gateway, err := New(128, map[Operation]Handler{{Method: "GET", Path: "/v1/sys/os"}: handler})
		if err != nil {
			t.Fatal("valid route handler registration rejected")
		}
		response, err := gateway.Handle(context.Background(), request("GET", "/v1/sys/os"))
		if err != nil || response.Status != http.StatusInternalServerError && response.Status != http.StatusBadGateway {
			t.Fatal("provider failure was not safely mapped")
		}
		if !json.Valid(response.Body) || strings.Contains(string(response.Body), "secret") {
			t.Fatal("provider details leaked in error response")
		}
	}
}
