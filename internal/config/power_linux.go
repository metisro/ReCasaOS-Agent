package config

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"syscall"
)

const powerName = "power.approved"

// The private file is the authorization boundary. Bind it to the exact
// enrollment so replacing the identity cannot silently transfer approval.
func powerBinding(id Identity) ([]byte, error) {
	raw, err := encode(id)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(append([]byte("power-v1:restart,off\n"), raw...))
	return hash[:], nil
}

func currentMember(dir int, id Identity) bool {
	if _, err := readFile(dir, leaveName); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	current, err := readIdentity(dir, Config{})
	return err == nil && current == id
}

func (s Store) PowerApproved(id Identity) bool {
	dir, err := s.directory(stateDir, false)
	if err != nil {
		return false
	}
	defer syscall.Close(dir)
	b, err := readFile(dir, powerName)
	if err != nil || !currentMember(dir, id) {
		return false
	}
	expected, err := powerBinding(id)
	return err == nil && bytes.Equal(b, expected)
}

func (s Store) ApprovePower(id Identity) error {
	dir, err := s.directory(stateDir, false)
	if err != nil {
		return err
	}
	defer syscall.Close(dir)
	if syscall.Flock(dir, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errBusy
	}
	if !currentMember(dir, id) {
		return errIdentity
	}
	if _, err := readFile(dir, powerName); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, err := powerBinding(id)
	if err != nil {
		return err
	}
	return atomicWrite(dir, powerName, data, 0600)
}

func (s Store) DisablePower() error {
	dir, err := s.directory(stateDir, false)
	if err != nil {
		return err
	}
	defer syscall.Close(dir)
	if syscall.Flock(dir, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errBusy
	}
	if err := syscall.Unlinkat(dir, powerName); err != nil && err != syscall.ENOENT {
		return errWrite
	}
	return syscall.Fsync(dir)
}
