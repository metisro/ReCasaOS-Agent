package system

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"testing"
	"time"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/config"
)

type memoryFiles struct {
	slots  map[int][]byte
	writes int
	fail   bool
}

func (m *memoryFiles) Read(visit func(int, []byte)) error {
	for i, b := range m.slots {
		visit(i, b)
	}
	return nil
}
func (m *memoryFiles) Write(i int, raw []byte) error {
	m.writes++
	if m.fail {
		return errors.New("disk full")
	}
	if raw == nil {
		delete(m.slots, i)
	} else {
		m.slots[i] = raw
	}
	return nil
}

func TestRollingWeek(t *testing.T) {
	files := &memoryFiles{slots: make(map[int][]byte)}
	a := archive{files: files}
	start := int64(1800000000)
	end := start + weekSeconds + 3720
	for at := start; at <= end; at += sampleSeconds {
		values := [metricCount]float64{25.25, 8, 1134567890, 2048000000, 1234, 5678, 8765, 4321, 39.12}
		row := pack(at, values)
		a.append(row)
		if (at-start)%(sampleSeconds*batchSize) == 0 && !a.flush() {
			t.Fatal("batch error")
		}
	}
	if !a.flush() || len(files.slots) != config.HistorySlots {
		t.Fatal("bad rotation", len(files.slots))
	}
	size := 0
	for _, b := range files.slots {
		size += len(b)
		var rows []sample
		if json.Unmarshal(b, &rows) != nil || len(rows) > 60 || rows[0][0] < end-weekSeconds || len(b) > 16<<10-256 {
			t.Fatal("invalid retention")
		}
	}
	t.Logf("%d bytes of JSON samples in %d blocks, %d writes", size, len(files.slots), files.writes)
	// One write per batch, plus the previous half-hour at boundaries
	// and the expiring block once the window reaches a full week.
	batches := (end-start)/(batchSize*sampleSeconds) + 2
	boundaries := (end - start) / slotSeconds
	trims := (end-start-weekSeconds)/(batchSize*sampleSeconds) + 2
	if int64(files.writes) > batches+boundaries+trims {
		t.Fatal("unbatched writes")
	}
	next := archive{files: files}
	if !next.restore(end) {
		t.Fatal("restore failed")
	}
	for i := range periods {
		if !reflect.DeepEqual(a.window(periods[i], end), next.window(periods[i], end)) {
			t.Fatal("changed chart", periods[i])
		}
	}
	if next.window(periods[4], end)[0].values[0].count != 56 {
		t.Fatal("first partial bucket retained expired values")
	}
	stale := archive{files: files}
	if !stale.restore(end+weekSeconds+1) || !stale.flush() || len(files.slots) != 0 {
		t.Fatal("stale data after downtime")
	}
}

func TestArchiveRecovery(t *testing.T) {
	files := &memoryFiles{slots: make(map[int][]byte), fail: true}
	a := archive{files: files}
	at := int64(1800000000)
	h := history{archive: &a}
	h.record(time.Unix(at, 0), utilizationData{Memory: &memoryData{Used: 111, Total: 222}}, counters{})
	row := a.blocks[slot(at)].rows[0]
	if a.flush() {
		t.Fatal("disk failure hidden")
	}
	files.fail = false
	if !a.flush() || len(files.slots) != 1 {
		t.Fatal("retry")
	}
	files.slots[slot(at+slotSeconds)] = []byte("truncated")
	b := archive{files: files}
	if b.restore(at + 3601) {
		t.Fatal("corrupt block accepted")
	}
	if len(b.window(periods[2], at+3601)) != 0 || len(buildReport(4, b.window(periods[4], at+3601)).Series) != 2 {
		t.Fatal("stale or lost samples")
	}
	b.append(row)
	b.append(row)
	if len(b.blocks[slot(at)].rows) != 1 {
		t.Fatal("duplicate within interval")
	}
	b.blocks[slot(at)].trim(at - 10)
	b.flush()
	if _, ok := files.slots[slot(at)]; ok {
		t.Fatal("future sample survived")
	}
}

func TestIdleHistoryAndStop(t *testing.T) {
	p := New(t.TempDir())
	put(t, p.root, "proc/meminfo", "MemTotal: 1024 kB\nMemAvailable: 512 kB\n")
	f := &memoryFiles{slots: make(map[int][]byte)}
	ctx, cancel := context.WithCancel(t.Context())
	stop := p.startHistory(ctx, f, io.Discard, 30*time.Second)
	until := time.Now().Add(2 * time.Second)
	for len(p.history.report(0).Series) == 0 {
		if time.Now().After(until) {
			t.Fatal("no sample without Fleet")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	stop()
	if f.writes != 1 {
		t.Fatal("unexpected writes", f.writes)
	}
	var h history
	next := archive{files: f}
	h.archive = &next
	if !next.restore(time.Now().Unix()) || !reflect.DeepEqual(h.report(1), p.history.report(1)) {
		t.Fatal("not restored")
	}
}
