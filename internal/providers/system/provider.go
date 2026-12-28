// Package system provides bounded, read-only host measurements for the
// confirmed ReCasaOS system overview endpoints.
package system

import (
	"bufio"
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/buildinfo"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/compat"
	"github.com/ReCasaOS/ReCasaOS-Agent/internal/fleet"
)

const cpuSampleInterval = 100 * time.Millisecond

type Provider struct {
	history history
	root    string
}

func New(root string) *Provider {
	if root == "" {
		root = "/"
	}
	return &Provider{root: filepath.Clean(root)}
}

func (p *Provider) path(name string) string {
	return filepath.Join(p.root, filepath.FromSlash(strings.TrimPrefix(name, "/")))
}

func (p *Provider) Handlers() map[compat.Operation]compat.Handler {
	return map[compat.Operation]compat.Handler{
		{Method: "GET", Path: "/v1/sys/version/check"}: compat.HandlerFunc(versionHandler),
		{Method: "GET", Path: "/v1/sys/os"}:            compat.HandlerFunc(p.osHandler),
		{Method: "GET", Path: "/v1/sys/stats/host"}:    compat.HandlerFunc(p.statsHandler),
		{Method: "GET", Path: "/v1/sys/utilization"}:   compat.HandlerFunc(p.utilizationHandler),
	}
}

// Overview adds "ReCasaOS " itself. No release lookup or system update
// is supported. See the accepted badge limitation in compatibility §7.2.
func versionHandler(context.Context, fleet.Request) (fleet.Response, error) {
	return response(struct {
		Current    string   `json:"current_version"`
		NeedUpdate bool     `json:"need_update"`
		Version    struct{} `json:"version"`
	}{Current: "Agent " + buildinfo.Version()})
}

type envelope struct {
	Success int    `json:"success"`
	Message string `json:"message"`
	Data    any    `json:"data"`
}

func response(data any) (fleet.Response, error) {
	body, err := json.Marshal(envelope{Success: 200, Message: "ok", Data: data})
	if err != nil {
		return fleet.Response{}, err
	}
	return fleet.Response{Status: 200, Headers: map[string]string{"Content-Type": "application/json"}, Body: body}, nil
}

type support struct {
	State string `json:"state"`
}

type osData struct {
	ID         string  `json:"id"`
	VersionID  string  `json:"version_id,omitempty"`
	Codename   string  `json:"codename,omitempty"`
	PrettyName string  `json:"pretty_name"`
	Arch       string  `json:"arch"`
	Known      bool    `json:"known"`
	Variant    string  `json:"variant,omitempty"`
	Support    support `json:"support"`
}

func parseRelease(raw string) map[string]string {
	values := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := scanner.Text()
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" || strings.ContainsAny(key, " \t\r\n") {
			continue
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') {
			if value[0] == '"' {
				if decoded, err := strconv.Unquote(value); err == nil {
					value = decoded
				}
			} else if value[len(value)-1] == '\'' {
				value = value[1 : len(value)-1]
			}
		}
		values[key] = value
	}
	return values
}

func (p *Provider) osData() osData {
	releaseBytes, err := os.ReadFile(p.path("/etc/os-release"))
	if err != nil {
		return osData{ID: "unknown", PrettyName: "Unknown Linux", Arch: runtime.GOARCH, Known: false, Support: support{State: "unknown"}}
	}
	release := parseRelease(string(releaseBytes))
	id := strings.ToLower(release["ID"])
	pretty := release["PRETTY_NAME"]
	if id == "" {
		id = "unknown"
	}
	if pretty == "" {
		pretty = id
	}
	_, markerErr := os.Stat(p.path("/etc/armbian-release"))
	armbian := markerErr == nil || strings.HasPrefix(strings.ToLower(pretty), "armbian")
	result := osData{ID: id, VersionID: release["VERSION_ID"], Codename: release["VERSION_CODENAME"], PrettyName: pretty, Arch: runtime.GOARCH, Known: false, Support: support{State: "unknown"}}
	if armbian {
		result.Variant = "armbian"
		result.Known = false
	}
	return result
}

func (p *Provider) osHandler(_ context.Context, _ fleet.Request) (fleet.Response, error) {
	return response(p.osData())
}

type cpuData struct {
	sampled     bool
	Percent     float64   `json:"percent"`
	Num         int       `json:"num"`
	Temperature *float64  `json:"temperature,omitempty"`
	Freq        float64   `json:"freq,omitempty"`
	Model       string    `json:"model,omitempty"`
	PerCore     []float64 `json:"per_core,omitempty"`
}

type memoryData struct {
	Total       uint64  `json:"total"`
	Available   uint64  `json:"available"`
	Used        uint64  `json:"used"`
	Free        uint64  `json:"free"`
	UsedPercent float64 `json:"usedPercent"`
}

type netData struct {
	Name        string `json:"name"`
	BytesSent   uint64 `json:"bytesSent"`
	BytesRecv   uint64 `json:"bytesRecv"`
	PacketsSent uint64 `json:"packetsSent"`
	PacketsRecv uint64 `json:"packetsRecv"`
	ErrIn       uint64 `json:"errin"`
	ErrOut      uint64 `json:"errout"`
	DropIn      uint64 `json:"dropin"`
	DropOut     uint64 `json:"dropout"`
	FIFoIn      uint64 `json:"fifoin"`
	FIFoOut     uint64 `json:"fifoout"`
	State       string `json:"state"`
	Time        int64  `json:"time"`
	Default     bool   `json:"default,omitempty"`
}

type diskData struct {
	Size uint64 `json:"size"`
	Used uint64 `json:"used"`
}

type utilizationData struct {
	CPU     *cpuData    `json:"cpu,omitempty"`
	Memory  *memoryData `json:"mem,omitempty"`
	Network []netData   `json:"net,omitempty"`
	Disk    *diskData   `json:"sys_disk,omitempty"`
}

func (p *Provider) utilizationHandler(ctx context.Context, _ fleet.Request) (fleet.Response, error) {
	return response(p.measure(ctx))
}

type cpuTicks struct{ values []uint64 }

func parseCPUTicks(raw string) map[string]cpuTicks {
	result := make(map[string]cpuTicks)
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 || fields[0] != "cpu" && !strings.HasPrefix(fields[0], "cpu") {
			continue
		}
		if fields[0] != "cpu" && len(fields[0]) <= 3 {
			continue
		}
		values := make([]uint64, 0, len(fields)-1)
		valid := true
		for _, field := range fields[1:] {
			value, err := strconv.ParseUint(field, 10, 64)
			if err != nil {
				valid = false
				break
			}
			values = append(values, value)
		}
		if valid {
			result[fields[0]] = cpuTicks{values: values}
		}
	}
	return result
}

func cpuPercent(before, after []uint64) (float64, bool) {
	if len(before) < 4 || len(after) < 4 || len(before) != len(after) {
		return 0, false
	}
	var totalBefore, totalAfter, idleBefore, idleAfter uint64
	for i := range before {
		totalBefore += before[i]
		totalAfter += after[i]
	}
	idleBefore = before[3]
	idleAfter = after[3]
	if len(before) > 4 {
		idleBefore += before[4]
	}
	if len(after) > 4 {
		idleAfter += after[4]
	}
	if totalAfter <= totalBefore || idleAfter < idleBefore {
		return 0, false
	}
	total, idle := totalAfter-totalBefore, idleAfter-idleBefore
	if idle > total {
		return 0, false
	}
	return math.Round((1-float64(idle)/float64(total))*1000) / 10, true
}

func (p *Provider) cpu(ctx context.Context) *cpuData {
	firstBytes, err := os.ReadFile(p.path("/proc/stat"))
	if err != nil {
		return &cpuData{Num: runtime.NumCPU()}
	}
	timer := time.NewTimer(cpuSampleInterval)
	select {
	case <-ctx.Done():
		timer.Stop()
		return &cpuData{Num: runtime.NumCPU()}
	case <-timer.C:
	}
	secondBytes, err := os.ReadFile(p.path("/proc/stat"))
	if err != nil {
		return &cpuData{Num: runtime.NumCPU()}
	}
	first, second := parseCPUTicks(string(firstBytes)), parseCPUTicks(string(secondBytes))
	result := &cpuData{Num: runtime.NumCPU()}
	if before, ok := first["cpu"]; ok {
		if after, ok := second["cpu"]; ok {
			result.Percent, result.sampled = cpuPercent(before.values, after.values)
		}
	}
	cores := make([]float64, 0, runtime.NumCPU())
	for i := 0; ; i++ {
		key := "cpu" + strconv.Itoa(i)
		before, okBefore := first[key]
		after, okAfter := second[key]
		if !okBefore || !okAfter {
			break
		}
		percent, _ := cpuPercent(before.values, after.values)
		cores = append(cores, percent)
	}
	if len(cores) > 0 {
		result.PerCore = cores
	}
	result.readCPUInfo(p)
	result.Temperature = p.temperature()
	return result
}

func (c *cpuData) readCPUInfo(p *Provider) {
	data, err := os.ReadFile(p.path("/proc/cpuinfo"))
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "model name", "Hardware", "Processor":
			if c.Model == "" {
				c.Model = strings.TrimSpace(value)
			}
		case "cpu MHz":
			if c.Freq == 0 {
				c.Freq, _ = strconv.ParseFloat(strings.TrimSpace(value), 64)
			}
		}
	}
}

func (p *Provider) temperature() *float64 {
	paths, _ := filepath.Glob(p.path("/sys/class/thermal/thermal_zone*/temp"))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		value, err := strconv.ParseFloat(strings.TrimSpace(string(data)), 64)
		if err != nil || value <= 0 {
			continue
		}
		if value > 1000 {
			value /= 1000
		}
		if value > 150 {
			continue
		}
		return &value
	}
	return nil
}

func (p *Provider) memory() *memoryData {
	data, err := os.ReadFile(p.path("/proc/meminfo"))
	if err != nil {
		return nil
	}
	values := make(map[string]uint64)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		fields[0] = strings.TrimSuffix(fields[0], ":")
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err == nil {
			if len(fields) > 2 && fields[2] == "kB" {
				value *= 1024
			}
			values[fields[0]] = value
		}
	}
	total, ok := values["MemTotal"]
	if !ok || total == 0 {
		return nil
	}
	available, ok := values["MemAvailable"]
	if !ok || available > total {
		return nil
	}
	used := total - available
	return &memoryData{Total: total, Available: available, Used: used, Free: values["MemFree"], UsedPercent: math.Round(float64(used)*1000/float64(total)) / 10}
}

func (p *Provider) network(now int64) []netData {
	data, err := os.ReadFile(p.path("/proc/net/dev"))
	if err != nil {
		return nil
	}
	defaults := make(map[string]bool)
	if routes, err := os.ReadFile(p.path("/proc/net/route")); err == nil {
		scanner := bufio.NewScanner(strings.NewReader(string(routes)))
		scanner.Scan()
		for scanner.Scan() {
			f := strings.Fields(scanner.Text())
			if len(f) > 1 && f[1] == "00000000" {
				defaults[f[0]] = true
			}
		}
	}
	result := make([]netData, 0)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := scanner.Text()
		_, after, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name := strings.TrimSpace(strings.TrimSuffix(line[:strings.Index(line, ":")], ":"))
		fields := strings.Fields(after)
		if len(fields) < 16 || name == "lo" {
			continue
		}
		v := make([]uint64, 16)
		valid := true
		for i := range v {
			v[i], err = strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		state := "unknown"
		if b, e := os.ReadFile(p.path("/sys/class/net/" + name + "/operstate")); e == nil {
			state = strings.TrimSpace(string(b))
		}
		result = append(result, netData{Name: name, BytesRecv: v[0], PacketsRecv: v[1], ErrIn: v[2], DropIn: v[3], FIFoIn: v[4], BytesSent: v[8], PacketsSent: v[9], ErrOut: v[10], DropOut: v[11], FIFoOut: v[12], State: state, Time: now, Default: defaults[name]})
	}
	return result
}

func (p *Provider) disk() *diskData {
	var stats syscall.Statfs_t
	if err := syscall.Statfs(p.root, &stats); err != nil {
		return nil
	}
	size := stats.Blocks * uint64(stats.Bsize)
	free := stats.Bavail * uint64(stats.Bsize)
	if size == 0 || free > size {
		return nil
	}
	return &diskData{Size: size, Used: size - free}
}
