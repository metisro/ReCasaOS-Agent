package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"syscall"
)

const controlsName = "controls.json"

var errControls = errors.New("invalid or stale Docker approvals")

type approval struct {
	Version int      `json:"version"`
	Targets []string `json:"targets"`
	Binding [32]byte `json:"binding"`
}

// Detect stale enrollment and accidental target edits. The trust boundary
// is the private directory and file ownership, not the checksum.
func approvalData(id Identity, targets []string) ([]byte, error) {
	if !id.Valid() || len(targets) == 0 || len(targets) > 8 {
		return nil, errControls
	}
	identity, err := encode(id)
	if err != nil {
		return nil, errControls
	}
	b, err := json.Marshal(targets)
	if err != nil || len(b) > 4096 {
		return nil, errControls
	}
	return json.Marshal(approval{1, targets, sha256.Sum256(append(identity, b...))})
}

func (s Store) SaveControls(id Identity, targets []string) error {
	data, err := approvalData(id, targets)
	if err != nil {
		return err
	}
	dir, err := s.directory(stateDir, false)
	if err != nil {
		return err
	}
	defer syscall.Close(dir)
	if syscall.Flock(dir, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errBusy
	}
	if current, err := readIdentity(dir, Config{}); err != nil || current != id {
		return errControls
	}
	if _, err := readFile(dir, leaveName); !errors.Is(err, os.ErrNotExist) {
		return errControls
	}
	if _, err := readFile(dir, controlsName); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return atomicWrite(dir, controlsName, data, 0600)
}

func (s Store) LoadControls(id Identity) ([]string, error) {
	dir, err := s.directory(stateDir, false)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(dir)
	if !currentMember(dir, id) {
		return nil, errControls
	}
	b, err := readFile(dir, controlsName)
	if err != nil {
		return nil, err
	}
	var a approval
	if json.Unmarshal(b, &a) != nil {
		return nil, errControls
	}
	want, err := approvalData(id, a.Targets)
	if err != nil || !bytes.Equal(b, want) {
		return nil, errControls
	}
	return a.Targets, nil
}
