package system

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/compat"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
)

func TestHistoryRequests(t *testing.T) {
	p := New(t.TempDir())
	put(t, p.root, "proc/meminfo", "MemTotal: 1024 kB\nMemAvailable: 512 kB\n")
	g, err := compat.New(4<<20, p.Handlers())
	if err != nil {
		t.Fatal(err)
	}
	req := fleet.Request{Type: "req", ID: "0123456789abcdef", Method: "GET", Path: "/v1/sys/stats/host"}
	check := func(want int) report {
		t.Helper()
		res, err := g.Handle(t.Context(), req)
		if err != nil || res.Status != want {
			t.Fatalf("status %d, want %d, err=%v", res.Status, want, err)
		}
		var body struct {
			Success int
			Data    report
		}
		if want == 200 && req.Path == "/v1/sys/stats/host" {
			if json.Unmarshal(res.Body, &body) != nil || body.Success != 200 || body.Data.Series == nil {
				t.Fatalf("bad envelope %s", res.Body)
			}
		}
		return body.Data
	}
	for _, q := range []string{"", "range=30m", "range=15m&range=15m", "range=live&id=x"} {
		req.Query = q
		check(400)
	}
	req.Query = "range=live"
	req.Body = []byte("{}")
	check(400)
	if !p.history.last.IsZero() {
		t.Fatal("invalid request collected data")
	}
	req.Path, req.Body, req.Query = "/v1/sys/utilization", nil, ""
	check(200)
	if p.history.last.IsZero() {
		t.Fatal("Overview did not collect a sample")
	}
	req.Path = "/v1/sys/stats/host"
	for q, step := range map[string]int64{"live": 30, "15m": 30, "1h": 60, "24h": 300, "7d": 1800} {
		req.Query = "range=" + q + "&token=ignored"
		r := check(200)
		if r.Step != step || len(r.Series) != 3 || r.Series[0].Chart != "memory" || r.Series[0].Points[0][1] != 524288 {
			t.Fatalf("bad %s report %+v", q, r)
		}
	}
}

func TestHostMetricsAndRates(t *testing.T) {
	var h history
	start := time.Unix(1800000000, 0)
	d := utilizationData{CPU: &cpuData{sampled: true, Percent: 25, Num: 8}, Memory: &memoryData{Used: 300, Total: 600}, Disk: &diskData{Size: 1000, Used: 700}, Network: []netData{{Name: "other"}, {Default: true, Name: "eth0", BytesRecv: 100, BytesSent: 20}}}
	h.record(start, d, sectors("x", "1 0 100 0 1 0 50"))
	if len(h.report(0).Series) != 5 {
		t.Fatal("rates without a baseline")
	}
	d.CPU.Percent = 50
	d.Network[1].BytesRecv += 1000
	d.Network[1].BytesSent += 300
	h.record(start.Add(10*time.Second), d, sectors("x", "1 0 120 0 1 0 60"))
	h.record(start, d, counters{})                     // stale concurrent reader
	h.record(start.Add(11*time.Second), d, counters{}) // too soon
	want := map[string]float64{"cpu/total": 300, "cpu/vcpus": 8, "memory/rss": 300, "memory/limit": 600, "network/rx": 100, "network/tx": 30, "disk/read": 1024, "disk/write": 512, "fs/free_percent": 30}
	for _, s := range h.report(1).Series {
		key := s.Chart + "/" + s.Name
		v, ok := want[key]
		if !ok || len(s.Points) != 1 || s.Points[0][0] != 1800000010 || s.Points[0][1] != v {
			t.Fatalf("%s=%v", key, s.Points)
		}
		if key == "cpu/total" && (s.Points[0][2] != 200 || s.Points[0][3] != 400) {
			t.Fatal("bad min/max")
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Fatal(want)
	}
	d.Network[1].BytesRecv = 0
	h.record(start.Add(30*time.Second), d, counters{"x", 0, 10})
	d.Network[1].Name = "eth1"
	h.record(start.Add(60*time.Second), d, counters{"y", 10, 20})
	h.record(start.Add(180*time.Second), d, counters{"y", 20, 30})
	for _, s := range h.report(0).Series {
		if (s.Chart == "network" || s.Chart == "disk") && len(s.Points) != 1 {
			t.Fatal("invented rate", s)
		}
	}
	if sectors("x", "0 1 X") != (counters{}) || sectors("x", "1 1 1 1 1 1 X") != (counters{}) {
		t.Fatal("invalid block stats accepted")
	}
}

func TestHistoryBoundsAndConcurrency(t *testing.T) {
	var h history
	if r := h.report(0); r.Series == nil || len(r.Series) != 0 {
		t.Fatal("expected empty array")
	}
	d := utilizationData{Memory: &memoryData{Total: 100, Used: 30}}
	start := time.Unix(1800000000, 0)
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 50 {
			h.report(i % len(periods))
		}
	})
	for i := range 22000 {
		h.record(start.Add(time.Duration(i)*30*time.Second), d, counters{})
	}
	wg.Wait()
	for i, p := range periods {
		if count := int64(len(h.windows[i])); count < p.span/p.step || count > p.span/p.step+1 {
			t.Fatal(p.query, count)
		}
	}
	h.record(start.Add(20*24*time.Hour), utilizationData{}, counters{})
	for i := range periods {
		if len(h.report(i).Series) != 0 {
			t.Fatal("expired points retained")
		}
	}
}
