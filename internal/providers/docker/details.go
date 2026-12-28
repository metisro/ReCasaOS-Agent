package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
)

const detailsPath = composePath + "{id}/containers"

type inspection struct {
	ID, Name        string
	State           struct{ Status, StartedAt, FinishedAt string }
	Config          *struct{ Labels map[string]string }
	HostConfig      struct{ AutoRemove *bool }
	NetworkSettings struct {
		Ports map[string][]struct{ HostPort string }
	}
}

type publisher struct {
	PublishedPort, TargetPort uint16
	Protocol                  string
}

type containerDetail struct {
	ID, Name, State, Status string
	Publishers              []publisher
}

type containerGroup struct {
	Main       string                       `json:"main"`
	Containers map[string][]containerDetail `json:"containers"`
}

func success(data any) (fleet.Response, error) {
	b, err := json.Marshal(struct {
		Data any `json:"data"`
	}{data})
	return fleet.Response{Status: 200, Headers: map[string]string{"Content-Type": "application/json"}, Body: b}, err
}

// Only the approved alias is valid. Path syntax is also checked by the gateway.
func (p *Provider) readTarget(r fleet.Request, suffix string) (*target, int) {
	if r.Method != http.MethodGet || r.Query != "" || len(r.Body) != 0 {
		return nil, 400
	}
	rest, ok := strings.CutPrefix(r.Path, composePath+alias)
	id, matched := strings.CutSuffix(rest, suffix)
	if !ok || !matched || !containerID.MatchString(id) || !p.controls.approved() {
		return nil, 403
	}
	t := p.controls.allowed[id]
	if t == nil {
		return nil, 403
	}
	return t, 200
}

func (p *Provider) details(ctx context.Context, r fleet.Request) (fleet.Response, error) {
	t, code := p.readTarget(r, "/containers")
	if code != 200 {
		return response(code, "Invalid container detail request", nil)
	}
	if !t.detailsBusy.CompareAndSwap(false, true) {
		return response(503, "Container details busy", nil)
	}
	defer t.detailsBusy.Store(false)
	v, code := p.inspect(ctx, t.candidate)
	if code != 200 {
		return response(code, "Cannot verify standalone container", nil)
	}
	if !p.controls.approved() {
		return response(403, "Target is not authorized", nil)
	}
	d := containerDetail{ID: t.candidate.id, Name: t.candidate.Name, State: v.State.Status, Publishers: []publisher{}}
	if d.State == "running" {
		if !d.addPorts(v) {
			return response(502, "Container port data unavailable", nil)
		}
	}
	d.Status = age(v, time.Now())
	return success(containerGroup{"standalone", map[string][]containerDetail{"standalone": {d}}})
}

func age(v inspection, now time.Time) string {
	at, pattern := v.State.StartedAt, "Up %d seconds"
	switch v.State.Status {
	case "exited":
		at, pattern = v.State.FinishedAt, "Exited %d seconds ago"
	case "running":
	default:
		return ""
	}
	start, err := time.Parse(time.RFC3339Nano, at)
	if err != nil || start.IsZero() || start.After(now) {
		return ""
	}
	return fmt.Sprintf(pattern, int64(now.Sub(start)/time.Second))
}

func (d *containerDetail) addPorts(v inspection) bool {
	if v.NetworkSettings.Ports == nil {
		return false
	}
	seen := map[publisher]bool{}
	for key, bindings := range v.NetworkSettings.Ports {
		if len(bindings) == 0 {
			continue
		}
		n, proto, ok := strings.Cut(key, "/")
		port, err := strconv.ParseUint(n, 10, 16)
		if !ok || err != nil || port == 0 || (proto != "tcp" && proto != "udp" && proto != "sctp") {
			return false
		}
		for _, b := range bindings {
			host, err := strconv.ParseUint(b.HostPort, 10, 16)
			if err != nil || host == 0 {
				return false
			}
			row := publisher{uint16(host), uint16(port), proto}
			if !seen[row] {
				if len(seen) >= 256 {
					return false
				}
				seen[row] = true
				d.Publishers = append(d.Publishers, row)
			}
		}
	}
	sort.Slice(d.Publishers, func(i, j int) bool {
		a, b := d.Publishers[i], d.Publishers[j]
		if a.PublishedPort != b.PublishedPort {
			return a.PublishedPort < b.PublishedPort
		}
		if a.TargetPort != b.TargetPort {
			return a.TargetPort < b.TargetPort
		}
		return a.Protocol < b.Protocol
	})
	return true
}

type cpuReading struct {
	CPU struct {
		Total  *uint64  `json:"total_usage"`
		PerCPU []uint64 `json:"percpu_usage"`
	} `json:"cpu_usage"`
	System uint64 `json:"system_cpu_usage"`
	Online uint32 `json:"online_cpus"`
}

type sample struct {
	ID     string
	Now    cpuReading `json:"cpu_stats"`
	Prev   cpuReading `json:"precpu_stats"`
	Memory struct {
		Usage *uint64
		Limit uint64
		Stats struct {
			V1 *uint64 `json:"total_inactive_file"`
			V2 *uint64 `json:"inactive_file"`
		}
	} `json:"memory_stats"`
}

type measurement struct {
	ID      string  `json:"container_id"`
	Service string  `json:"service"`
	CPU     float64 `json:"cpu_percent"`
	Used    uint64  `json:"memory_used"`
	Limit   uint64  `json:"memory_limit"`
}

func (s sample) measure(id string) (measurement, bool) {
	n, prev, m := s.Now, s.Prev, s.Memory
	cpus := int(n.Online)
	if cpus == 0 {
		cpus = len(n.CPU.PerCPU)
	}
	if s.ID != id || cpus <= 0 || prev.System == 0 || n.System <= prev.System ||
		n.CPU.Total == nil || prev.CPU.Total == nil || *n.CPU.Total < *prev.CPU.Total ||
		m.Usage == nil || m.Limit == 0 {
		return measurement{}, false
	}
	// Percent of one core. The UI converts to cores, including values above one.
	cpu := float64(*n.CPU.Total-*prev.CPU.Total) / float64(n.System-prev.System) * float64(cpus) * 100
	used := *m.Usage
	if cache := m.Stats.V1; cache != nil && *cache < used {
		used -= *cache
	} else if cache := m.Stats.V2; cache != nil && *cache < used {
		used -= *cache
	}
	return measurement{id, "standalone", cpu, used, m.Limit}, true
}

func (p *Provider) stats(ctx context.Context, r fleet.Request) (fleet.Response, error) {
	t, code := p.readTarget(r, "/containers/stats")
	if code != 200 {
		return response(code, "Invalid statistics request", nil)
	}
	if !t.statsBusy.CompareAndSwap(false, true) {
		return response(503, "Statistics busy", nil)
	}
	defer t.statsBusy.Store(false)
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	v, code := p.inspect(ctx, t.candidate)
	if code != 200 {
		return response(code, "Cannot verify standalone container", nil)
	}
	if !p.controls.approved() {
		return response(403, "Target is not authorized", nil)
	}
	if v.State.Status != "running" {
		return success([]measurement{})
	}
	// stream=false with one-shot left false requests a paired CPU sample.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, enginePath+t.candidate.id+"/stats?stream=false", nil)
	if err != nil {
		return response(502, "Statistics unavailable", nil)
	}
	res, err := p.transport.RoundTrip(req)
	if err != nil {
		return response(503, "Statistics unavailable", nil)
	}
	defer res.Body.Close()
	const maxSample = 512 << 10
	if res.StatusCode != 200 || res.ContentLength > maxSample {
		return response(502, "Statistics unavailable", nil)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxSample+1))
	var s sample
	if err != nil || len(b) > maxSample || json.Unmarshal(b, &s) != nil {
		return response(502, "Invalid statistics", nil)
	}
	row, ok := s.measure(t.candidate.id)
	if !ok {
		return response(502, "Incomplete statistics", nil)
	}
	if !p.controls.approved() {
		return response(403, "Target is not authorized", nil)
	}
	return success([]measurement{row})
}
