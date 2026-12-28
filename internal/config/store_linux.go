package config

import (
	"errors"
	"os"
	"syscall"
)

// Store uses / on the installed host or a trusted staging root in tests.
type Store struct{ Root string }

func (s Store) LoadConfig() (Config, error) {
	dir, err := s.directory(configDir, false)
	if err != nil {
		return Config{}, err
	}
	defer syscall.Close(dir)
	data, err := readFile(dir, configName)
	if err != nil {
		return Config{}, err
	}
	return Parse(data)
}

// Init creates missing directories and the public configuration. No identity
// is generated before a successful enrollment.
func (s Store) Init() error {
	dir, err := s.directory(configDir, true)
	if err != nil {
		return err
	}
	defer syscall.Close(dir)
	if syscall.Flock(dir, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errBusy
	}
	data, err := readFile(dir, configName)
	missing := errors.Is(err, os.ErrNotExist)
	if missing {
		data = defaultYAML
	} else if err != nil {
		return err
	}
	if _, err = Parse(data); err != nil {
		return err
	}
	state, err := s.directory(stateDir, true)
	if err != nil {
		return err
	}
	syscall.Close(state)
	if missing {
		return atomicWrite(dir, configName, data, 0644)
	}
	return nil
}

func readIdentity(dir int, c Config) (Identity, error) {
	data, err := readFile(dir, stateName)
	if err != nil {
		return Identity{}, err
	}
	id, err := decode(data)
	if err != nil {
		return Identity{}, err
	}
	if c.MasterURL != "" && c.MasterURL != id.MasterURL {
		return Identity{}, ErrMasterMismatch
	}
	return id, nil
}

// LoadIdentity returns os.ErrNotExist only when the identity file is absent.
func (s Store) LoadIdentity(c Config) (Identity, error) {
	dir, err := s.directory(stateDir, false)
	if errors.Is(err, os.ErrNotExist) {
		return Identity{}, os.ErrNotExist
	}
	if err != nil {
		return Identity{}, err
	}
	defer syscall.Close(dir)
	return readIdentity(dir, c)
}

// SaveIdentity refuses to replace unreadable, corrupt or unsafe state.
func (s Store) SaveIdentity(c Config, id Identity) error {
	data, err := encode(id)
	if err != nil {
		return err
	}
	if c.MasterURL != "" && c.MasterURL != id.MasterURL {
		return ErrMasterMismatch
	}
	dir, err := s.directory(stateDir, false)
	if err != nil {
		return err
	}
	defer syscall.Close(dir)
	if syscall.Flock(dir, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errBusy
	}
	if !s.JoinAllowed() {
		return errIdentity
	}
	if _, err := readIdentity(dir, c); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return atomicWrite(dir, stateName, data, 0600)
}

// RemoveIdentity safely removes the saved Fleet identity. A missing record
// is already unenrolled and therefore succeeds; unsafe or corrupt records
// are preserved for explicit recovery.
func (s Store) RemoveIdentity() error {
	dir, err := s.directory(stateDir, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer syscall.Close(dir)
	if syscall.Flock(dir, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errBusy
	}
	if err := atomicWrite(dir, leaveName, []byte("leave\n"), 0600); err != nil {
		return err
	}
	for _, name := range []string{renewalName, renewalRequired} {
		if err := syscall.Unlinkat(dir, name); err != nil && err != syscall.ENOENT {
			return errWrite
		}
	}
	if err := clearHistory(dir); err != nil {
		return err
	}
	if err := syscall.Unlinkat(dir, aptName); err != nil && err != syscall.ENOENT {
		return errWrite
	}
	if err := syscall.Unlinkat(dir, powerName); err != nil && err != syscall.ENOENT {
		return errWrite
	}
	if err := syscall.Unlinkat(dir, controlsName); err != nil && err != syscall.ENOENT {
		return errWrite
	}
	data, err := readFile(dir, stateName)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := decode(data); err != nil {
		return err
	}
	if syscall.Unlinkat(dir, stateName) != nil {
		return errWrite
	}
	if syscall.Fsync(dir) != nil {
		return ErrSync
	}
	return nil
}

// LeaveRequested reports whether a separate join process was asked to stop.
func (s Store) LeaveRequested() (bool, error) {
	dir, err := s.directory(stateDir, false)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer syscall.Close(dir)
	data, err := readFile(dir, leaveName)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if string(data) != "leave\n" {
		return false, ErrCorrupt
	}
	return true, nil
}

// ClearLeaveRequest starts a new join attempt after a previous leave.
func (s Store) ClearLeaveRequest() error {
	dir, err := s.directory(stateDir, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer syscall.Close(dir)
	if syscall.Flock(dir, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errBusy
	}
	data, err := readFile(dir, leaveName)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if string(data) != "leave\n" {
		return ErrCorrupt
	}
	if syscall.Unlinkat(dir, leaveName) != nil || syscall.Fsync(dir) != nil {
		return errWrite
	}
	return nil
}
