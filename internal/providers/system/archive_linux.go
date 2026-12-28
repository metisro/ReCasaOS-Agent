package system

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
)

const (
	sampleSeconds = 30
	slotSeconds   = 1800
	weekSeconds   = 7 * 24 * 3600
	batchSize     = 10
)

// Unix seconds followed by the nine numeric metrics in labels order.
// -1 means unavailable. Percentages use hundredths, rates use bytes/s.
// Never store interface names, device IDs or counter baselines.
type sample [1 + metricCount]int64

func scale(i int) float64 {
	if i == cpuTotal || i == fsFree {
		return 100
	}
	return 1
}
func pack(at int64, values [metricCount]float64) sample {
	row := sample{at}
	for i, v := range values {
		n := math.Round(v * scale(i))
		row[i+1] = -1
		if n >= 0 && n < math.MaxInt64 {
			row[i+1] = int64(n)
		}
	}
	return row
}
func (s sample) values() (values [metricCount]float64) {
	for i, n := range s[1:] {
		values[i] = math.NaN()
		if n >= 0 {
			values[i] = float64(n) / scale(i)
		}
	}
	return
}

type historyStorage interface {
	Read(func(int, []byte)) error
	Write(int, []byte) error
}
type block struct {
	rows  []sample
	dirty bool
}
type archive struct {
	files  historyStorage
	blocks [config.HistorySlots]block
}

func slot(at int64) int { return int(at / slotSeconds % config.HistorySlots) }

// Restore each block independently. Never derive a rate across a reboot.
func (a *archive) restore(now int64) bool {
	ok := true
	err := a.files.Read(func(i int, raw []byte) {
		var rows []sample
		if json.Unmarshal(raw, &rows) != nil || len(rows) == 0 || len(rows) > slotSeconds/sampleSeconds {
			ok = false
			return
		}
		for j, row := range rows {
			if row[0] <= 0 || slot(row[0]) != i || row[0]/slotSeconds != rows[0][0]/slotSeconds ||
				(j > 0 && rows[j-1][0]/sampleSeconds >= row[0]/sampleSeconds) {
				ok = false
				return
			}
		}
		a.blocks[i].rows = rows
		a.blocks[i].trim(now)
	})
	return err == nil && ok
}

// Read only the requested span. Rebuild partial boundary buckets from
// the same samples before and after restart, even across ring wrap.
func (a *archive) window(p period, now int64) []bucket {
	var items []bucket
	first := now - p.span
	for n := first / slotSeconds; n <= now/slotSeconds; n++ {
		if n < 0 {
			continue
		}
		for _, row := range a.blocks[n%config.HistorySlots].rows {
			if row[0] >= first && row[0] <= now {
				items = addPoint(items, p.step, row[0], row.values())
			}
		}
	}
	return items
}

func (b *block) trim(now int64) {
	for len(b.rows) > 0 && b.rows[0][0] < now-weekSeconds {
		b.rows = b.rows[1:]
		b.dirty = true
	}
	for len(b.rows) > 0 && b.rows[len(b.rows)-1][0] > now {
		b.rows = b.rows[:len(b.rows)-1]
		b.dirty = true
	}
}

func (a *archive) append(row sample) {
	if row[0] <= 0 {
		return
	}
	for i := range a.blocks {
		a.blocks[i].trim(row[0])
	}
	b := &a.blocks[slot(row[0])]
	if n := len(b.rows); n > 0 && b.rows[n-1][0]/sampleSeconds == row[0]/sampleSeconds {
		b.rows[n-1] = row
	} else {
		b.rows = append(b.rows, row)
	}
	b.dirty = true
}

// One writer owns the archive. Keep dirty blocks on failure, bounded by
// the same ring as on disk. No filesystem operation holds the chart lock.
func (a *archive) flush() bool {
	ok := true
	for i := range a.blocks {
		b := &a.blocks[i]
		if !b.dirty {
			continue
		}
		var data []byte
		if len(b.rows) > 0 {
			data, _ = json.Marshal(b.rows)
		}
		if a.files.Write(i, data) != nil {
			ok = false
			continue
		}
		b.dirty = false
	}
	return ok
}

// StartHistory runs once before publishing the installed service's handlers.
// Its lifetime spans Fleet reconnects. Stop waits for the final batch.
func (p *Provider) StartHistory(parent context.Context, files config.HistoryFiles, log io.Writer) func() {
	return p.startHistory(parent, files, log, sampleSeconds*time.Second)
}
func (p *Provider) startHistory(parent context.Context, files historyStorage, log io.Writer, interval time.Duration) func() {
	a := &archive{files: files}
	p.history.archive = a
	if !a.restore(time.Now().Unix()) {
		fmt.Fprintln(log, "Some host history could not be loaded. Continuing with available samples.")
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		warned := false
		flush := func() {
			ok := a.flush()
			if !ok && !warned {
				fmt.Fprintln(log, "Host history write failed. Keeping samples in memory.")
			}
			warned = !ok
		}
		defer flush()
		for n := 0; ctx.Err() == nil; n++ {
			data := p.snapshot(ctx)
			disk := p.rootIO()
			if ctx.Err() != nil {
				return
			}
			now := time.Now()
			p.history.record(now, data, disk)
			if n%batchSize == 0 {
				flush()
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return func() { cancel(); <-done }
}
