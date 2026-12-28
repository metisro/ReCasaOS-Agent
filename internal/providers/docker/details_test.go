package docker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
)

func savedProvider(t *testing.T, steps ...exchange) *Provider {
	t.Helper()
	p, err := scripted(t, steps...).RestoreControls([]string{firstID + "/worker"}, io.Discard, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func detailRequest(id string, stats bool) fleet.Request {
	r := gridRequest()
	r.Path = composePath + alias + id + "/containers"
	if stats {
		r.Path += "/stats"
	}
	return r
}

func TestApprovedDetails(t *testing.T) {
	step := inspectStep("running")
	step.body = strings.TrimSuffix(step.body, "}") + `,"NetworkSettings":{"Ports":{
 "80/tcp":[{"HostIp":"PRIVATE","HostPort":"8080"},{"HostPort":"8080"}],
 "53/udp":[{"HostPort":"5353"}],"22/tcp":null}}}`
	p := savedProvider(t, step)
	body := throughGateway(t, p, detailRequest(firstID, false), 200)
	var result struct{ Data containerGroup }
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatal(err)
	}
	rows := result.Data.Containers[result.Data.Main]
	if len(rows) != 1 || rows[0].Name != "worker" || rows[0].ID != firstID || rows[0].State != "running" || bytes.Contains(body, []byte("HostIp")) ||
		len(rows[0].Publishers) != 2 || rows[0].Publishers[0] != (publisher{5353, 53, "udp"}) || rows[0].Publishers[1] != (publisher{8080, 80, "tcp"}) {
		t.Fatal("incorrect or unsafe Fleet details")
	}
	var v inspection
	now := time.Unix(100, 0)
	v.State.Status = "running"
	v.State.StartedAt = time.Unix(10, 0).UTC().Format(time.RFC3339)
	if age(v, now) != "Up 90 seconds" {
		t.Fatal("start age")
	}
	v.State.Status = "exited"
	v.State.FinishedAt = v.State.StartedAt
	if age(v, now) != "Exited 90 seconds ago" || age(v, time.Unix(5, 0)) != "" {
		t.Fatal("stop age")
	}
}

func statsStep() exchange {
	return exchange{"GET", "/v1.44/containers/" + firstID + "/stats?stream=false", 200, fmt.Sprintf(`{"id":"%s",
 "precpu_stats":{"cpu_usage":{"total_usage":100},"system_cpu_usage":500},
 "cpu_stats":{"cpu_usage":{"total_usage":125},"system_cpu_usage":600,"online_cpus":8},
 "memory_stats":{"usage":900,"limit":1024,"stats":{"inactive_file":100}},"name":"PRIVATE"}`, firstID)}
}

func TestApprovedStats(t *testing.T) {
	step := statsStep()
	for _, v1 := range []bool{false, true} {
		if v1 {
			step.body = strings.Replace(step.body, "inactive_file", "total_inactive_file", 1)
			step.body = strings.Replace(step.body, `"online_cpus":8`, `"online_cpus":0`, 1)
			step.body = strings.Replace(step.body, `"total_usage":125`, `"total_usage":125,"percpu_usage":[1,2,3,4,5,6,7,8]`, 1)
		}
		p := savedProvider(t, inspectStep("running"), step)
		body := throughGateway(t, p, detailRequest(firstID, true), 200)
		var response struct{ Data []measurement }
		if json.Unmarshal(body, &response) != nil || len(response.Data) != 1 || response.Data[0] != (measurement{firstID, "standalone", 200, 800, 1024}) {
			t.Fatal("wrong CPU, memory, or target")
		}
	}
	stopped := savedProvider(t, inspectStep("exited"))
	if body := throughGateway(t, stopped, detailRequest(firstID, true), 200); string(body) != `{"data":[]}` {
		t.Fatal("false stopped measurement")
	}
}

func TestApprovedStatsRejectInvalid(t *testing.T) {
	for _, pair := range [][2]string{{firstID, secondID}, {"125", "99"}, {"600", "500"}, {"900", "null"}, {"1024", "0"}, {"PRIVATE", strings.Repeat("x", 513<<10)}} {
		step := statsStep()
		step.body = strings.Replace(step.body, pair[0], pair[1], 1)
		throughGateway(t, savedProvider(t, inspectStep("running"), step), detailRequest(firstID, true), 502)
	}
	for _, stats := range []bool{true, false} {
		r := detailRequest(firstID, stats)
		throughGateway(t, scripted(t), r, 501)
		p := savedProvider(t)
		throughGateway(t, p, detailRequest(secondID, stats), 403)
		r.Query = "stream=1"
		throughGateway(t, p, r, 400)
		r.Query = ""
		r.Body = []byte("{}")
		throughGateway(t, p, r, 400)
		changed := inspectStep("running")
		changed.body = strings.Replace(changed.body, "worker", "renamed", 1)
		throughGateway(t, savedProvider(t, changed), detailRequest(firstID, stats), 409)
	}
	throughGateway(t, savedProvider(t, inspectStep("running")), detailRequest(firstID, false), 502)
}

func TestRestoredSelection(t *testing.T) {
	for _, keys := range [][]string{nil, {firstID + "/worker", firstID + "/other"}, {"short/worker"}, {firstID + "/../x"}, {firstID}} {
		if p, err := scripted(t).RestoreControls(keys, io.Discard, func() bool { return true }); err == nil || p != nil {
			t.Fatal("accepted invalid stored target")
		}
	}
	p := savedProvider(t, inspectStep("running"), exchange{"POST", "/v1.44/containers/" + firstID + "/restart", 204, ""})
	if k := p.ApprovalKeys(); len(k) != 1 || k[0] != firstID+"/worker" {
		t.Fatal("slot not preserved")
	}
	throughGateway(t, p, statusRequest(secondID, "restart"), 403)
	throughGateway(t, p, statusRequest(firstID, "restart"), 200)
}

func TestApprovedReadBoundaries(t *testing.T) {
	// Fleet requests both resources together. Each may be in flight once.
	p := savedProvider(t, inspectStep("exited"), inspectStep("exited"))
	target := p.controls.allowed[firstID]
	target.statsBusy.Store(true)
	throughGateway(t, p, detailRequest(firstID, true), 503)
	throughGateway(t, p, detailRequest(firstID, false), 200)
	target.statsBusy.Store(false)
	target.detailsBusy.Store(true)
	throughGateway(t, p, detailRequest(firstID, false), 503)
	throughGateway(t, p, detailRequest(firstID, true), 200)
	for _, suffix := range []string{"", "/apps", "/events", "/export"} {
		r := gridRequest()
		r.Path = "/v2/app_management/logs" + suffix
		throughGateway(t, p, r, 501)
	}
}

func TestApprovedPortValidation(t *testing.T) {
	for _, ports := range []string{
		`{"80/tcp":[{"HostPort":"65536"}]}`,
		`{"80/PRIVATE":[{"HostPort":"80"}]}`,
		`{"0/udp":[{"HostPort":"80"}]}`,
		`{"80/tcp":[{"HostPort":"PRIVATE"}]}`,
	} {
		step := inspectStep("running")
		step.body = strings.TrimSuffix(step.body, "}") + `,"NetworkSettings":{"Ports":` + ports + `}}`
		throughGateway(t, savedProvider(t, step), detailRequest(firstID, false), 502)
	}
	var bindings []string
	for i := 1; i <= 257; i++ {
		bindings = append(bindings, fmt.Sprintf(`{"HostPort":"%d"}`, i))
	}
	for _, n := range []int{256, 257} {
		data := `{"NetworkSettings":{"Ports":{"80/tcp":[` + strings.Join(bindings[:n], ",") + `]}}}`
		var v inspection
		var d containerDetail
		if json.Unmarshal([]byte(data), &v) != nil || d.addPorts(v) != (n == 256) {
			t.Fatal("publisher limit")
		}
	}
}
