package config

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"syscall"
)

const aptName = "apt.state"

// Bind the small, private job record to this enrollment. The digest detects
// accidental changes. File and directory ownership provide access control.
func aptRecord(id Identity, data []byte) ([]byte, error) {
	raw, err := encode(id)
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	hash.Write([]byte("apt-v1\n"))
	hash.Write(raw)
	hash.Write(data)
	return append(hash.Sum(nil), data...), nil
}

func readAPT(dir int, id Identity) ([]byte, error) {
	if !currentMember(dir, id) {
		return nil, errIdentity
	}
	raw, err := readFile(dir, aptName)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) <= sha256.Size {
		return nil, ErrCorrupt
	}
	data := raw[sha256.Size:]
	want, err := aptRecord(id, data)
	if err != nil || !bytes.Equal(raw, want) {
		return nil, ErrCorrupt
	}
	return data, nil
}

func (s Store) LoadAPT(id Identity) ([]byte, error) {
	dir, err := s.directory(stateDir, false)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(dir)
	return readAPT(dir, id)
}

// SwapAPT serializes approval, revocation and one-time consumption. The
// caller must discard its plan on a conflicting write, never retry it.
func (s Store) SwapAPT(id Identity, old, next []byte) error {
	dir, err := s.directory(stateDir, false)
	if err != nil {
		return err
	}
	defer syscall.Close(dir)
	if syscall.Flock(dir, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errBusy
	}
	current, err := readAPT(dir, id)
	if err != nil {
		return err
	}
	if !bytes.Equal(old, current) {
		return errBusy
	}
	if len(next) == 0 {
		if err := syscall.Unlinkat(dir, aptName); err != nil && err != syscall.ENOENT {
			return errWrite
		}
		return syscall.Fsync(dir)
	}
	data, err := aptRecord(id, next)
	if err != nil || len(data) > maxFileSize {
		return errWrite
	}
	return atomicWrite(dir, aptName, data, 0600)
}
