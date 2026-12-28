package config

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"syscall"
)

// A week of half-hour slots and the partial slot at the other end.
const HistorySlots = 7*48 + 1
const historyPrefix = "host-"

type HistoryFiles struct {
	Store Store
	ID    Identity
}

func slotName(i int) string { return fmt.Sprintf("%s%03d.json", historyPrefix, i) }

func historyDirectory(parent int) (int, error) {
	fd, err := syscall.Openat(parent, "history", syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 {
		syscall.Close(fd)
		return -1, ErrUnsafe
	}
	return fd, nil
}

// Only the dedicated history directory is writable in the systemd sandbox.
// Coordinate writes with local leave, never hold the lock between batches.
func (h HistoryFiles) access(write bool, fn func(int) error) error {
	parent, err := h.Store.directory(stateDir, false)
	if err != nil {
		return err
	}
	defer syscall.Close(parent)
	if write && syscall.Flock(parent, syscall.LOCK_SH|syscall.LOCK_NB) != nil {
		return errBusy
	}
	if !currentMember(parent, h.ID) {
		return errIdentity
	}
	dir, err := historyDirectory(parent)
	if err != nil {
		return err
	}
	defer syscall.Close(dir)
	return fn(dir)
}

type historyBlock struct {
	Data    json.RawMessage `json:"samples"`
	Binding [32]byte        `json:"binding"`
}

func (h HistoryFiles) binding(i int, data []byte) [32]byte {
	// currentMember already matched a validated identity.
	raw, _ := encode(h.ID)
	sum := sha256.New()
	fmt.Fprintf(sum, "history-v1/%d\n", i)
	sum.Write(raw)
	sum.Write(data)
	var out [32]byte
	sum.Sum(out[:0])
	return out
}

// A damaged or foreign block must never contaminate the other slots.
func (h HistoryFiles) Read(visit func(int, []byte)) error {
	return h.access(false, func(dir int) error {
		var problem error
		for i := range HistorySlots {
			raw, err := readFile(dir, slotName(i))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			var b historyBlock
			if err != nil || json.Unmarshal(raw, &b) != nil || b.Binding != h.binding(i, b.Data) {
				problem = ErrCorrupt
				continue
			}
			visit(i, b.Data)
		}
		return problem
	})
}

// Write replaces one bounded JSON block. A nil batch retires an old slot.
func (h HistoryFiles) Write(i int, data []byte) error {
	if i < 0 || i >= HistorySlots || len(data) > maxFileSize {
		return ErrUnsafe
	}
	return h.access(true, func(dir int) error {
		name := slotName(i)
		if _, err := readFile(dir, name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if data == nil {
			if err := syscall.Unlinkat(dir, name); err != nil && err != syscall.ENOENT {
				return errWrite
			}
			return syscall.Fsync(dir)
		}
		raw, err := json.Marshal(historyBlock{data, h.binding(i, data)})
		if err != nil || len(raw) > maxFileSize {
			return errWrite
		}
		return atomicWrite(dir, name, raw, 0600)
	})
}

func clearHistory(parent int) error {
	dir, err := historyDirectory(parent)
	if err == syscall.ENOENT {
		return nil
	}
	if err != nil {
		return err
	}
	defer syscall.Close(dir)
	for i := range HistorySlots {
		if err := syscall.Unlinkat(dir, slotName(i)); err != nil && err != syscall.ENOENT {
			return errWrite
		}
	}
	return syscall.Fsync(dir)
}
