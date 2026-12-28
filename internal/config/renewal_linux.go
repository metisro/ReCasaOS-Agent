package config

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"syscall"

	"github.com/ReCasaOS/ReCasaOS-Agent/internal/security"
)

const (
	renewalName     = "elite.pin"
	renewalRequired = "elite.required"
)

// Keep the original enrollment byte-for-byte for the installed helpers,
// approvals and history. Only the transport uses this private replacement.
// The digest detects a stale enrollment or damaged file, not a local attacker.
func renewalRecord(id Identity, pin security.Secret) ([]byte, error) {
	raw, err := encode(id)
	if err != nil {
		return nil, err
	}
	data := []byte(pin.Reveal())
	sum := sha256.Sum256(append(append([]byte("elite-pin-v1\n"), raw...), data...))
	return append(sum[:], data...), nil
}

func readTransport(dir int, c Config, id Identity) (Identity, error) {
	data, err := readFile(dir, renewalName)
	marker, merr := readFile(dir, renewalRequired)
	if errors.Is(err, os.ErrNotExist) && merr == nil {
		// The first renewal may have published both files between reads.
		data, err = readFile(dir, renewalName)
	}
	if errors.Is(merr, os.ErrNotExist) && errors.Is(err, os.ErrNotExist) {
		return id, nil
	}
	if err != nil || len(data) != sha256.Size+64 || !pinnedElite(c, id) {
		return Identity{}, ErrCorrupt
	}
	wire := id
	wire.CertificateSHA256 = security.NewSecret(string(data[sha256.Size:]))
	want, e := renewalRecord(id, wire.CertificateSHA256)
	if e != nil || !wire.Valid() || !bytes.Equal(data, want) {
		return Identity{}, ErrCorrupt
	}
	// A crash before creating the guard can only leave the original pin.
	if errors.Is(merr, os.ErrNotExist) && wire == id {
		return id, nil
	}
	if merr != nil || string(marker) != "required-v1\n" {
		return Identity{}, ErrCorrupt
	}
	return wire, nil
}

// TransportIdentity returns the only authorized pin for an enrollment.
// Never retry a failed lookup with the original identity.
func (s Store) TransportIdentity(c Config, id Identity) (Identity, error) {
	dir, err := s.directory(stateDir, false)
	if err != nil {
		return Identity{}, err
	}
	defer syscall.Close(dir)
	if !currentMember(dir, id) {
		return Identity{}, errIdentity
	}
	return readTransport(dir, c, id)
}

// RenewElite commits only the independently verified candidate after consent.
// Compare the previous transport record as well as the original enrollment
// so concurrent approvals, leave or replacement invalidate stale reviews.
func (s Store) RenewElite(c Config, id, previous Identity, der []byte) error {
	next, err := EliteCandidate(c, id, der)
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
	cfg, err := s.LoadConfig()
	if err != nil || cfg != c || !currentMember(dir, id) {
		return errIdentity
	}
	current, err := readTransport(dir, c, id)
	if err != nil || current != previous {
		return errIdentity
	}
	if current == next {
		return nil
	}
	if current == id {
		// Seed the current value before making the file mandatory. Failed
		// preparation leaves the original pin effective. Only the final rename
		// can change trust. Losing either file after activation fails closed.
		original, err := renewalRecord(id, id.CertificateSHA256)
		if err != nil {
			return err
		}
		if err = atomicWrite(dir, renewalName, original, 0600); err != nil {
			return err
		}
		if err = atomicWrite(dir, renewalRequired, []byte("required-v1\n"), 0600); err != nil {
			return err
		}
	}
	data, err := renewalRecord(id, next.CertificateSHA256)
	if err != nil {
		return err
	}
	return atomicWrite(dir, renewalName, data, 0600)
}

// JoinAllowed prevents a fresh join from bypassing a renewed transport pin.
func (s Store) JoinAllowed() bool {
	dir, err := s.directory(stateDir, false)
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil {
		return false
	}
	defer syscall.Close(dir)
	for _, name := range []string{renewalName, renewalRequired} {
		if _, err := readFile(dir, name); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}
