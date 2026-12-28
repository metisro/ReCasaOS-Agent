package system

import (
	"context"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
)

// A service sampler or Fleet reads populate history. Window and step are seconds.
// Each range stores at most span/step+1 aggregates, even under heavy polling.
type period struct {
	query      string
	span, step int64
}

var periods = [...]period{
	{"range=live", 300, 30}, {"range=15m", 900, 30}, {"range=1h", 3600, 60},
	{"range=24h", 86400, 300}, {"range=7d", 604800, 1800},
}

const (
	cpuTotal = iota
	cpuCores
	memoryUsed
	memoryLimit
	networkRX
	networkTX
	diskRead
	diskWrite
	fsFree
	metricCount
)

var labels = [metricCount][2]string{
	cpuTotal: {"cpu", "total"}, cpuCores: {"cpu", "vcpus"},
	memoryUsed: {"memory", "rss"}, memoryLimit: {"memory", "limit"},
	networkRX: {"network", "rx"}, networkTX: {"network", "tx"},
	diskRead: {"disk", "read"}, diskWrite: {"disk", "write"}, fsFree: {"fs", "free_percent"},
}

type aggregate struct {
	sum, min, max float64
	count         int
}
type bucket struct {
	at     int64
	values [metricCount]aggregate
}
type counters struct {
	device  string
	in, out uint64
}
type history struct {
	archive   *archive
	mu        sync.Mutex
	last      time.Time
	net, disk counters
	windows   [len(periods)][]bucket
}
type series struct {
	Chart  string       `json:"chart"`
	Name   string       `json:"name"`
	Points [][4]float64 `json:"points"`
}
type report struct {
	Step   int64    `json:"step_seconds"`
	Series []series `json:"series"`
}

func (p *Provider) snapshot(ctx context.Context) utilizationData {
	return utilizationData{CPU: p.cpu(ctx), Memory: p.memory(), Network: p.network(time.Now().Unix()), Disk: p.disk()}
}

func (p *Provider) measure(ctx context.Context) utilizationData {
	data := p.snapshot(ctx)
	if p.history.archive == nil && ctx.Err() == nil {
		disk := p.rootIO()
		p.history.record(time.Now(), data, disk)
	}
	return data
}

func (p *Provider) statsHandler(ctx context.Context, r fleet.Request) (fleet.Response, error) {
	if r.Method == "GET" && len(r.Body) == 0 {
		for i, window := range periods {
			if r.Query != window.query {
				continue
			}
			if p.history.archive == nil {
				p.measure(ctx)
			}
			if err := ctx.Err(); err != nil {
				return fleet.Response{}, err
			}
			return response(p.history.report(i))
		}
	}
	return fleet.Response{Status: 400, Body: []byte(`{"message":"Invalid host statistics request"}`), Headers: map[string]string{"Content-Type": "application/json"}}, nil
}

// Use the block device of the root filesystem once, never both a partition
// and its parent. Linux block statistics count sectors in 512-byte units.
func (p *Provider) rootIO() counters {
	var st syscall.Stat_t
	if syscall.Stat(p.root, &st) != nil {
		return counters{}
	}
	dev := uint64(st.Dev)
	major := ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xfffff000)
	minor := (dev & 0xff) | ((dev >> 12) & 0xffffff00)
	device := fmt.Sprintf("%d:%d", major, minor)
	raw, err := os.ReadFile(p.path("/sys/dev/block/" + device + "/stat"))
	if err != nil {
		return counters{}
	}
	return sectors(device, string(raw))
}

func sectors(device, raw string) counters {
	fields := strings.Fields(raw)
	if len(fields) < 7 {
		return counters{}
	}
	read, e1 := strconv.ParseUint(fields[2], 10, 64)
	write, e2 := strconv.ParseUint(fields[6], 10, 64)
	if e1 != nil || e2 != nil {
		return counters{}
	}
	return counters{device, read, write}
}

func networkCounters(rows []netData) counters {
	for _, r := range rows {
		if r.Default {
			return counters{r.Name, r.BytesRecv, r.BytesSent}
		}
	}
	return counters{}
}

func (h *history) record(now time.Time, data utilizationData, disk counters) {
	h.mu.Lock()
	defer h.mu.Unlock()
	seconds := now.Sub(h.last).Seconds()
	// Concurrent readers can finish in reverse order. Ignore late samples.
	if !h.last.IsZero() && (now.Before(h.last) || (seconds < 2 && now.Unix() >= h.last.Unix())) {
		return
	}
	if now.Unix() < h.last.Unix() {
		// A wall-clock correction must not leave points in the future.
		h.windows = [len(periods)][]bucket{}
		seconds = 0
	}
	net := networkCounters(data.Network)
	var values [metricCount]float64
	for i := range values {
		values[i] = math.NaN()
	}
	if cpu := data.CPU; cpu != nil && cpu.sampled && cpu.Num > 0 {
		values[cpuCores] = float64(cpu.Num)
		values[cpuTotal] = cpu.Percent * float64(cpu.Num)
	}
	if m := data.Memory; m != nil && m.Total > 0 {
		values[memoryUsed] = float64(m.Used)
		values[memoryLimit] = float64(m.Total)
	}
	if d := data.Disk; d != nil && d.Size > 0 && d.Used <= d.Size {
		values[fsFree] = 100 * float64(d.Size-d.Used) / float64(d.Size)
	}
	// Do not turn a counter reset, interface change or long idle gap into a spike.
	rates := func(index int, prev, cur counters, scale float64) {
		if seconds < 2 || seconds > 90 || cur.device == "" || cur.device != prev.device || cur.in < prev.in || cur.out < prev.out {
			return
		}
		values[index] = float64(cur.in-prev.in) * scale / seconds
		values[index+1] = float64(cur.out-prev.out) * scale / seconds
	}
	rates(networkRX, h.net, net, 1)
	rates(diskRead, h.disk, disk, 512)
	h.last, h.net, h.disk = now, net, disk
	at := now.Unix()
	if h.archive != nil {
		h.archive.append(pack(at, values))
		return
	}
	for i, p := range periods {
		items := h.windows[i]
		for len(items) > 0 && items[0].at < at-p.span {
			items = items[1:]
		}
		h.windows[i] = addPoint(items, p.step, at, values)
	}
}

func addPoint(items []bucket, step, at int64, values [metricCount]float64) []bucket {
	if len(items) == 0 || items[len(items)-1].at/step != at/step {
		items = append(items, bucket{})
	}
	b := &items[len(items)-1]
	b.at = at
	for j, v := range values {
		if math.IsNaN(v) {
			continue
		}
		a := &b.values[j]
		if a.count == 0 || v < a.min {
			a.min = v
		}
		if a.count == 0 || v > a.max {
			a.max = v
		}
		a.sum += v
		a.count++
	}
	return items
}

func (h *history) report(index int) report {
	h.mu.Lock()
	defer h.mu.Unlock()
	items := h.windows[index]
	if h.archive != nil {
		items = h.archive.window(periods[index], time.Now().Unix())
	}
	return buildReport(index, items)
}

func buildReport(index int, items []bucket) report {
	result := report{Step: periods[index].step, Series: []series{}}
	for j, label := range labels {
		s := series{Chart: label[0], Name: label[1]}
		for _, b := range items {
			a := b.values[j]
			if a.count > 0 {
				s.Points = append(s.Points, [4]float64{float64(b.at), a.sum / float64(a.count), a.min, a.max})
			}
		}
		if len(s.Points) > 0 {
			result.Series = append(result.Series, s)
		}
	}
	return result
}
