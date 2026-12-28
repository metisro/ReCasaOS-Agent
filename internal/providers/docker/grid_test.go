package docker

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/compat"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
)

func gridRequest() fleet.Request {
	return fleet.Request{Type: "req", ID: "0123456789abcdef", Method: "GET", Path: gridPath}
}

// Exercise the real transport without using a host Docker installation.
func fakeEngine(t *testing.T, status int, body string) (*compat.Gateway, *atomic.Int32) {
	t.Helper()
	p := New()
	var calls atomic.Int32
	p.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls.Add(1)
		client, server := net.Pipe()
		done := make(chan struct{})
		t.Cleanup(func() { client.Close(); server.Close(); <-done })
		go func() {
			defer close(done)
			defer server.Close()
			server.SetDeadline(time.Now().Add(4 * time.Second))
			req, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				t.Error("could not read Engine request")
				return
			}
			defer req.Body.Close()
			if req.Method != "GET" || req.RequestURI != "/v1.44/containers/json?all=1" || req.Host != "docker" || req.ContentLength != 0 ||
				req.Header.Get("Authorization") != "" || req.Header.Get("Accept") != "" || req.Header.Get("Content-Type") != "" {
				t.Error("unexpected Docker request or forwarded Fleet header")
			}
			fmt.Fprintf(server, "HTTP/1.1 %d Test\r\nContent-Type: application/json\r\nLocation: http://untrusted.invalid/\r\nConnection: close\r\n\r\n", status)
			io.WriteString(server, body)
		}()
		return client, nil
	}
	if p.transport.Proxy != nil || len(p.Handlers()) != 1 {
		t.Fatal("unexpected proxy or handler")
	}
	g, err := compat.New(4<<20, p.Handlers())
	if err != nil {
		t.Fatal(err)
	}
	return g, &calls
}

func TestViewOnlyGrid(t *testing.T) {
	id1, id2, id3 := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	standalone := fmt.Sprintf(`{"Id":"%s","Names":["/alias/link","/worker"],"State":"Exited","Status":"PRIVATE","Image":"PRIVATE","Command":"PRIVATE","Labels":{"secret":"PRIVATE","com.docker.compose.project":"../PRIVATE"}}`, id1)
	replica := func(id, name string) string {
		return fmt.Sprintf(`{"Id":"%s","Names":["/%s"],"State":"running","Labels":{"com.docker.compose.project":"my_stack","com.docker.compose.service":"web","com.docker.compose.project.config_files":"PRIVATE","app_type":"v2app","update_available":"true"}}`, id, name)
	}
	body := "[" + strings.Join([]string{replica(id3, "stack-web-2"), standalone, replica(id2, "stack-web-1"), standalone}, ",") + "]"
	g, calls := fakeEngine(t, 200, body)
	req := gridRequest()
	req.Query = "token=PRIVATE"
	req.Headers = map[string]string{"Accept": "application/json", "Content-Type": "text/plain"}
	res, err := g.Handle(t.Context(), req)
	if err != nil || res.Status != 200 || res.Headers["Content-Type"] != "application/json" || calls.Load() != 1 {
		t.Fatal("grid failed")
	}
	var result struct {
		Message string
		Data    []map[string]any
	}
	if json.Unmarshal(res.Body, &result) != nil || result.Message != gridMessage || len(result.Data) != 3 {
		t.Fatal("invalid grid envelope or duplicate IDs")
	}
	for i, row := range result.Data {
		title, ok := row["title"].(map[string]any)
		if !ok || len(title) != 1 || title["en_us"] != []string{"worker", "stack-web-1", "stack-web-2"}[i] ||
			row["name"] != []string{id1, id2, id3}[i] || row["app_type"] != "container" || row["status"] != []string{"exited", "running", "running"}[i] {
			t.Fatal("bad row identity, actionability, title or state")
		}
		if i == 0 && len(row) != 4 || i > 0 && (len(row) != 5 || row["compose_project"] != "my_stack") {
			t.Fatal("unexpected grid metadata")
		}
	}
	if strings.Contains(string(res.Body), "PRIVATE") || strings.Contains(string(res.Body), "update_available") {
		t.Fatal("private metadata or fabricated update flag")
	}
}

func TestEmptyAndFailedSnapshots(t *testing.T) {
	good := fmt.Sprintf(`{"Id":"%s","State":"running","Names":["/app"]}`, strings.Repeat("a", 64))
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   int
	}{
		{"empty", 200, "[]", 200},
		{"null", 200, "null", 502},
		{"partial", 200, "[" + good + ",", 502},
		{"trailing", 200, "[] {}", 502},
		{"malformed", 200, "PRIVATE", 502},
		{"redirect", 302, "PRIVATE", 502},
		{"unauthorized", 403, "PRIVATE", 502},
		{"oversized", 200, "[]" + strings.Repeat(" ", maxListBytes), 502},
		{"too many", 200, "[" + strings.Repeat(good+",", maxContainers) + good + "]", 502},
		{"conflict", 200, "[" + good + "," + strings.Replace(good, "running", "paused", 1) + "]", 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, calls := fakeEngine(t, tc.status, tc.body)
			res, err := g.Handle(t.Context(), gridRequest())
			if err != nil || calls.Load() != 1 || res.Status != tc.want || !json.Valid(res.Body) || strings.Contains(string(res.Body), "PRIVATE") {
				t.Fatal("unsafe or unexpected Engine result")
			}
			if strings.Contains(string(res.Body), `"data":[]`) != (tc.want == 200) {
				t.Fatal("false empty inventory")
			}
		})
	}
}

func TestGridDoesNotProxy(t *testing.T) {
	g, calls := fakeEngine(t, 200, "[]")
	for _, tc := range []struct {
		method, path, query, body string
		want                      int
	}{
		{"POST", gridPath, "", "", 403},
		{"GET", gridPath, "all=0", "", 400},
		{"GET", gridPath, "", "{}", 400},
		{"GET", "/v2/app_management/compose", "", "", 501},
		{"GET", "/v2/app_management/compose/project/containers", "", "", 501},
		{"PUT", "/v2/app_management/compose/project/status", "", "", 501},
		{"GET", "/containers/json", "", "", 403},
	} {
		req := gridRequest()
		req.Method, req.Path, req.Query, req.Body = tc.method, tc.path, tc.query, []byte(tc.body)
		res, err := g.Handle(t.Context(), req)
		if err != nil || res.Status != tc.want || calls.Load() != 0 {
			t.Fatal("unexpected Docker access or response")
		}
	}
}

// A successful inventory read grants no project control, even when a
// container ID, display name or Compose label fits the relay ID grammar.
func TestInventoryCannotAuthorizeLifecycle(t *testing.T) {
	id := strings.Repeat("a", 64)
	body := fmt.Sprintf(`[{"Id":"%s","Names":["/worker"],"State":"running"},
		{"Id":"%s","Names":["/web"],"State":"exited","Labels":{"com.docker.compose.project":"demo"}}]`,
		id, strings.Repeat("b", 64))
	g, calls := fakeEngine(t, 200, body)
	if res, err := g.Handle(t.Context(), gridRequest()); err != nil || res.Status != 200 || calls.Load() != 1 {
		t.Fatal("expected one successful inventory read")
	}

	check := func(method, path, payload string, want int) {
		t.Helper()
		req := gridRequest()
		req.Method, req.Path, req.Body = method, path, []byte(payload)
		req.Headers = map[string]string{"Accept": "application/json", "Content-Type": "application/json"}
		res, err := g.Handle(t.Context(), req)
		var result struct{ Message string }
		if err != nil || res.Status != want || json.Unmarshal(res.Body, &result) != nil || result.Message == "" {
			t.Errorf("%s %s %s: expected JSON refusal %d, got %d", method, path, payload, want, res.Status)
		}
		if calls.Load() != 1 {
			t.Fatal("lifecycle request reached Docker")
		}
	}
	for _, action := range []string{"start", "stop", "restart"} {
		for _, target := range []string{id, id[:12], "worker", "demo", "missing"} {
			check("PUT", "/v2/app_management/compose/"+target+"/status", `"`+action+`"`, 501)
		}
		check("POST", "/v1.44/containers/"+id+"/"+action, "", 403)
	}
	check("PUT", "/v2/app_management/compose/demo/status", `"recreate"`, 501)
	check("PATCH", "/v2/app_management/compose/demo", "", 501)
}

func TestRowValidation(t *testing.T) {
	valid := summary{ID: strings.Repeat("d", 64), Names: []string{"/test_1"}, State: "running"}
	for _, s := range []string{"created", "running", "paused", "restarting", "removing", "exited", "dead", "unexpected"} {
		c := valid
		c.State = s
		r, err := row(c)
		if s == "unexpected" {
			s = "unknown"
		}
		if err != nil || r.Status != s {
			t.Fatal("wrong state")
		}
	}
	for _, id := range []string{"project", valid.ID[:12], strings.ToUpper(valid.ID), valid.ID + "/", valid.ID[:63] + "z"} {
		c := valid
		c.ID = id
		if _, err := row(c); err == nil {
			t.Fatal("invalid ID accepted")
		}
	}
	for _, name := range []string{"", "/a/../b", "/a?x", "/a\nb", "/a%20", "/a\\b", "/" + strings.Repeat("z", 256)} {
		c := valid
		c.Names = []string{name}
		if _, err := row(c); err == nil {
			t.Fatal("invalid name accepted")
		}
	}
}

func TestUnavailableAndBounded(t *testing.T) {
	p := newProvider(t.TempDir() + "/missing.sock")
	res, err := p.grid(t.Context(), gridRequest())
	if err != nil || res.Status != 503 || strings.Contains(string(res.Body), "sock") {
		t.Fatal("missing socket should be redacted")
	}
	started := make(chan struct{})
	p.transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			s.SetDeadline(time.Now().Add(3 * time.Second))
			http.ReadRequest(bufio.NewReader(s))
			close(started)
			io.Copy(io.Discard, s)
		}()
		return c, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan fleet.Response, 1)
	go func() { r, _ := p.grid(ctx, gridRequest()); done <- r }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("request did not start")
	}
	if r, _ := p.grid(t.Context(), gridRequest()); r.Status != 503 {
		t.Fatal("busy provider accepted a second read")
	}
	cancel()
	select {
	case r := <-done:
		if r.Status == 200 || p.busy.Load() {
			t.Fatal("bad cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("did not cancel")
	}
}
