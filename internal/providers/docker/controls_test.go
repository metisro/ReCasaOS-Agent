package docker

import (
	"bufio"
	"bytes"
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

var (
	firstID    = strings.Repeat("a", 64)
	secondID   = strings.Repeat("b", 64)
	testTarget = Candidate{id: firstID, Name: "worker", State: "running"}
)

func inspectBody(id, name, state string) string {
	return fmt.Sprintf(`{"Id":"%s","Name":"/%s","State":{"Status":"%s"},"Config":{"Labels":{},"Env":["PRIVATE"]},"HostConfig":{"AutoRemove":false}}`, id, name, state)
}

type exchange struct {
	method, path string
	code         int
	body         string
}

// Every dial must consume one expected request in order, even after errors.
func scripted(t *testing.T, steps ...exchange) *Provider {
	t.Helper()
	p := New()
	var calls atomic.Int32
	t.Cleanup(func() {
		if got := int(calls.Load()); got != len(steps) {
			t.Errorf("got %d Engine calls, want %d", got, len(steps))
		}
	})
	p.transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
		i := int(calls.Add(1)) - 1
		if i >= len(steps) {
			t.Error("unexpected Engine access")
			return nil, io.EOF
		}
		step := steps[i]
		c, s := net.Pipe()
		done := make(chan struct{})
		t.Cleanup(func() { c.Close(); s.Close(); <-done })
		go func() {
			defer close(done)
			defer s.Close()
			s.SetDeadline(time.Now().Add(4 * time.Second))
			req, err := http.ReadRequest(bufio.NewReader(s))
			if err != nil {
				t.Error("missing Engine request")
				return
			}
			defer req.Body.Close()
			if req.Method != step.method || req.RequestURI != step.path || req.Host != "docker" || req.ContentLength != 0 ||
				req.Header.Get("Authorization") != "" || req.Header.Get("Content-Type") != "" || req.Header.Get("Accept") != "" {
				t.Errorf("unexpected request at step %d", i)
			}
			if step.code == 0 {
				return
			}
			fmt.Fprintf(s, "HTTP/1.1 %d Test\r\nConnection: close\r\nLocation: http://untrusted.invalid/\r\n\r\n%s", step.code, step.body)
		}()
		return c, nil
	}
	return p
}

func inspectStep(state string) exchange {
	return exchange{"GET", "/v1.44/containers/" + firstID + "/json", 200, inspectBody(firstID, "worker", state)}
}

func statusRequest(id, action string) fleet.Request {
	r := gridRequest()
	r.Method = "PUT"
	r.Path = composePath + alias + id + "/status"
	r.Body = []byte(`"` + action + `"`)
	r.Headers = map[string]string{"Accept": "application/json", "Content-Type": "application/json; charset=utf-8"}
	return r
}

func throughGateway(t *testing.T, p *Provider, r fleet.Request, want int) []byte {
	t.Helper()
	g, err := compat.New(4<<20, p.Handlers())
	if err != nil {
		t.Fatal(err)
	}
	res, err := g.Handle(t.Context(), r)
	if err != nil || res.Status != want || !json.Valid(res.Body) || bytes.Contains(res.Body, []byte("PRIVATE")) {
		t.Fatalf("unexpected or unsafe response %d, want %d", res.Status, want)
	}
	return res.Body
}

func TestStandaloneLifecycle(t *testing.T) {
	list := exchange{"GET", "/v1.44/containers/json?all=1", 200, fmt.Sprintf(`[
	{"Id":"%s","Names":["/worker"],"State":"running"},
	{"Id":"%s","Names":["/other"],"State":"running"},
	{"Id":"%s","Names":["/managed"],"State":"exited","Labels":{"com.docker.compose.service":"web"}}]`, firstID, secondID, strings.Repeat("c", 64))}
	post := func(action string) exchange {
		return exchange{"POST", "/v1.44/containers/" + firstID + "/" + action, 204, ""}
	}
	stopped := list
	stopped.body = strings.Replace(list.body, "running", "exited", 1)
	p := scripted(t, list, inspectStep("running"), list, inspectStep("running"), post("stop"), stopped,
		inspectStep("exited"), post("start"), inspectStep("running"), post("restart"))
	choices, err := p.Candidates(t.Context())
	if err != nil || len(choices) != 2 || choices[0] != testTarget {
		t.Fatal("bad local candidates")
	}
	var audit bytes.Buffer
	active, err := p.WithControls(t.Context(), choices[:1], &audit)
	if err != nil || len(p.Handlers()) != 1 || len(active.Handlers()) != 4 {
		t.Fatal("unexpected permissions")
	}
	choices[0] = choices[1] // Mutating the caller's slice cannot transfer approval.
	checkGrid := func(state string) {
		var grid struct{ Data []item }
		body := throughGateway(t, active, gridRequest(), 200)
		if json.Unmarshal(body, &grid) != nil || len(grid.Data) != 3 || bytes.Contains(body, []byte("update_available")) {
			t.Fatal("unexpected grid")
		}
		row := grid.Data[0]
		if row.Name != alias+firstID || row.Type != "v2app" || row.Title.English != "Standalone Docker · worker" || row.Status != state ||
			grid.Data[1].Type != "container" || grid.Data[1].Name != secondID || grid.Data[2].Type != "container" {
			t.Fatal("wrong control mapping")
		}
	}
	checkGrid("running")
	throughGateway(t, active, statusRequest(firstID, "stop"), 200)
	checkGrid("exited")
	throughGateway(t, active, statusRequest(firstID, "start"), 200)
	throughGateway(t, active, statusRequest(firstID, "restart"), 200)
	if strings.Count(audit.String(), "slot=1 status=200") != 3 || strings.Contains(audit.String(), firstID) || strings.Contains(audit.String(), "PRIVATE") {
		t.Fatal("unsafe or missing audit")
	}
}

func TestStandaloneRejections(t *testing.T) {
	p := scripted(t, inspectStep("running"))
	var audit bytes.Buffer
	active, err := p.WithControls(t.Context(), []Candidate{testTarget}, &audit)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{firstID[:12], secondID, "worker", strings.ToUpper(firstID), "demo"} {
		throughGateway(t, active, statusRequest(id, "stop"), 403)
	}
	r := statusRequest(firstID, "stop")
	r.Path = composePath + firstID + "/status"
	throughGateway(t, active, r, 403)
	for _, body := range []string{`"recreate"`, `"update"`, `"STOP"`, `"stop" "start"`, `{"action":"stop"}`, `"PRIVATE"`, "", strings.Repeat("a", 1000)} {
		r := statusRequest(firstID, "stop")
		r.Body = []byte(body)
		throughGateway(t, active, r, 400)
	}
	for _, media := range []string{"text/plain", "application/json;charset=ascii", "application/json;action=stop", ""} {
		r := statusRequest(firstID, "stop")
		if media == "" {
			r.Headers = nil
		} else {
			r.Headers["Content-Type"] = media
		}
		throughGateway(t, active, r, 400)
	}
	r = statusRequest(firstID, "stop")
	r.Query = "t=0"
	throughGateway(t, active, r, 400)
	r.Method = "PATCH"
	r.Path = composePath + alias + firstID
	r.Query = ""
	throughGateway(t, active, r, 501)
	r.Method = "GET"
	r.Path = composePath + alias + secondID + "/containers"
	r.Body = nil
	throughGateway(t, active, r, 403)
	active.controls.allowed[firstID].busy.Store(true)
	throughGateway(t, active, statusRequest(firstID, "stop"), 409)
	if strings.Contains(audit.String(), "PRIVATE") || strings.Contains(audit.String(), firstID) || !strings.Contains(audit.String(), "status=403") {
		t.Fatal("unsafe denial audit")
	}
}

func TestStandaloneRevalidation(t *testing.T) {
	good := inspectStep("running")
	for _, tc := range []struct {
		name, from, to string
		want           int
	}{
		{"new ID", firstID, secondID, 409}, {"renamed", "worker", "replacement", 409},
		{"auto-remove", "false", "true", 409}, {"missing policy", "false", "null", 502},
		{"compose", `"Labels":{}`, `"Labels":{"com.docker.compose.project":"!"}`, 409},
		{"swarm", `"Labels":{}`, `"Labels":{"com.docker.swarm.task.id":"xyz"}`, 409},
		{"paused", "running", "paused", 409}, {"already stopped", "running", "exited", 409},
		{"malformed", "{", "[", 502}, {"oversize", "PRIVATE", strings.Repeat("x", maxInspectBytes), 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := good
			changed.body = strings.Replace(good.body, tc.from, tc.to, 1)
			p := scripted(t, good, changed)
			active, err := p.WithControls(t.Context(), []Candidate{testTarget}, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			throughGateway(t, active, statusRequest(firstID, "stop"), tc.want)
		})
	}
}

func TestStandaloneNoRetry(t *testing.T) {
	for _, tc := range []struct{ code, want int }{{0, 502}, {200, 502}, {304, 409}, {307, 502}, {404, 404}, {500, 502}} {
		p := scripted(t, inspectStep("running"), inspectStep("running"), exchange{"POST", "/v1.44/containers/" + firstID + "/restart", tc.code, "PRIVATE"})
		active, err := p.WithControls(t.Context(), []Candidate{testTarget}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		throughGateway(t, active, statusRequest(firstID, "restart"), tc.want)
	}
}

func TestStandaloneSelectionFailsClosed(t *testing.T) {
	p := scripted(t, inspectStep("running"))
	for _, choices := range [][]Candidate{nil, make([]Candidate, MaxTargets+1), {{id: "short", Name: "worker"}}, {testTarget, testTarget}} {
		if got, err := p.WithControls(t.Context(), choices, io.Discard); err == nil || got != nil || len(p.Handlers()) != 1 {
			t.Fatal("invalid allowlist accepted")
		}
	}
}

func TestStandaloneConcurrentActions(t *testing.T) {
	p := scripted(t, inspectStep("running"), inspectStep("running"), exchange{"POST", "/v1.44/containers/" + firstID + "/stop", 204, ""})
	// Hold the first action at revalidation while a conflicting one arrives.
	dial := p.transport.DialContext
	checking, release := make(chan struct{}), make(chan struct{})
	var attempts atomic.Int32
	p.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if attempts.Add(1) == 2 {
			close(checking)
			select {
			case <-release:
			case <-time.After(4 * time.Second):
				return nil, io.EOF
			}
		}
		return dial(ctx, network, addr)
	}
	var audit bytes.Buffer
	active, err := p.WithControls(t.Context(), []Candidate{testTarget}, &audit)
	if err != nil {
		t.Fatal(err)
	}
	g, err := compat.New(4<<20, active.Handlers())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() { res, _ := g.Handle(t.Context(), statusRequest(firstID, "stop")); done <- res.Status }()
	select {
	case <-checking:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("action did not start")
	}
	second, err := g.Handle(t.Context(), statusRequest(firstID, "restart"))
	close(release)
	if first := <-done; first != 200 || err != nil || second.Status != 409 || strings.Count(audit.String(), "submitting") != 1 {
		t.Fatal("concurrent actions were not serialized")
	}
}

type failedAudit struct{}

func (failedAudit) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestStandaloneAuditUnavailable(t *testing.T) {
	p := scripted(t, inspectStep("running"), inspectStep("running"))
	active, err := p.WithControls(t.Context(), []Candidate{testTarget}, failedAudit{})
	if err != nil {
		t.Fatal(err)
	}
	throughGateway(t, active, statusRequest(firstID, "stop"), 503)
}

func TestServiceRevocation(t *testing.T) {
	keys := []string{firstID + "/worker"}
	if p, err := scripted(t).RestoreControls(keys, io.Discard, nil); err == nil || p != nil {
		t.Fatal("missing approval source")
	}
	list := exchange{"GET", "/v1.44/containers/json?all=1", 200, fmt.Sprintf(`[{"Id":"%s","Names":["/worker"],"State":"running"}]`, firstID)}
	var audit bytes.Buffer
	enabled := true
	p, err := scripted(t, list, list).RestoreControls(keys, &audit, func() bool { return enabled })
	if err != nil {
		t.Fatal(err)
	}
	grid := func(want string) {
		var g struct{ Data []item }
		if json.Unmarshal(throughGateway(t, p, gridRequest(), 200), &g) != nil || len(g.Data) != 1 || g.Data[0].Type != want {
			t.Fatal("wrong presentation")
		}
	}
	grid("v2app")
	enabled = false
	throughGateway(t, p, statusRequest(firstID, "restart"), 403)
	// A later grant requires an explicit restart. No stale card can trigger
	// an inspect, action or read after failure. Inventory still works.
	enabled = true
	for _, req := range []fleet.Request{statusRequest(firstID, "start"), statusRequest(firstID, "stop"), detailRequest(firstID, false), detailRequest(firstID, true)} {
		throughGateway(t, p, req, 403)
	}
	grid("container")
	if strings.Contains(audit.String(), firstID) || strings.Count(audit.String(), "Inventory only") != 1 {
		t.Fatal("unexpected revocation audit")
	}
}

func TestRecheckDuringDockerOperation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		req   fleet.Request
		steps []exchange
	}{
		{"write", statusRequest(firstID, "restart"), []exchange{inspectStep("running")}},
		{"details", detailRequest(firstID, false), []exchange{inspectStep("exited")}},
		{"before stats", detailRequest(firstID, true), []exchange{inspectStep("running")}},
		{"after stats", detailRequest(firstID, true), []exchange{inspectStep("running"), statsStep()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			p, err := scripted(t, tc.steps...).RestoreControls([]string{firstID + "/worker"}, io.Discard, func() bool { calls++; return calls <= len(tc.steps) })
			if err != nil {
				t.Fatal(err)
			}
			throughGateway(t, p, tc.req, 403)
		})
	}
}
