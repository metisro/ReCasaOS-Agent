package config

import (
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	configDir  = "etc/recasaos-agent"
	stateDir   = "var/lib/recasaos-agent"
	configName = "config.yaml"
	stateName  = "identity.json"
	leaveName  = "leave.request"
)

var (
	ErrUnsafe = errors.New("unsafe agent file type, ownership or permissions")
	errRead   = errors.New("cannot read agent files")
	errWrite  = errors.New("cannot persist agent files")
	ErrSync   = errors.New("file replaced but directory sync failed, check state before retrying")
	errBusy   = errors.New("agent files are locked or unavailable")
)

func trusted(st *syscall.Stat_t) bool {
	return (st.Uid == 0 || st.Uid == uint32(os.Geteuid())) && st.Mode&0022 == 0
}

// Walk fixed components relative to open directory descriptors. The staging
// root itself is supplied by the administrator, never by configuration.
func (s Store) directory(path string, create bool) (int, error) {
	if !filepath.IsAbs(s.Root) || filepath.Clean(s.Root) != s.Root {
		return -1, ErrUnsafe
	}
	const flags = syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_DIRECTORY | syscall.O_NOFOLLOW
	fd, err := syscall.Open(s.Root, flags, 0)
	if err != nil {
		return -1, errRead
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || !trusted(&st) {
		syscall.Close(fd)
		return -1, ErrUnsafe
	}
	for part := range strings.SplitSeq(path, "/") {
		next, err := syscall.Openat(fd, part, flags, 0)
		if err == syscall.ENOENT && create {
			mode := uint32(0755)
			if part == "recasaos-agent" && path == stateDir {
				mode = 0700
			}
			if err = syscall.Mkdirat(fd, part, mode); err == nil {
				if syscall.Fsync(fd) != nil {
					syscall.Close(fd)
					return -1, errWrite
				}
			} else if err != syscall.EEXIST {
				syscall.Close(fd)
				return -1, errWrite
			}
			next, err = syscall.Openat(fd, part, flags, 0)
		}
		syscall.Close(fd)
		if err == syscall.ENOENT {
			return -1, os.ErrNotExist
		}
		if err != nil {
			return -1, ErrUnsafe
		}
		fd = next
		if syscall.Fstat(fd, &st) != nil || !trusted(&st) {
			syscall.Close(fd)
			return -1, ErrUnsafe
		}
	}
	if path == stateDir && (st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700) {
		syscall.Close(fd)
		return -1, ErrUnsafe
	}
	return fd, nil
}

func readFile(dir int, name string) ([]byte, error) {
	fd, err := syscall.Openat(dir, name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err == syscall.ENOENT {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, ErrUnsafe
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st syscall.Stat_t
	// A concurrent rename can leave our already-open snapshot with no
	// directory entry. Multiple links still mean an unsafe shared file.
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink > 1 || !trusted(&st) {
		return nil, ErrUnsafe
	}
	if (name == stateName || name == leaveName || name == controlsName || name == powerName || name == aptName || name == renewalName || name == renewalRequired || strings.HasPrefix(name, historyPrefix)) && (st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0600) {
		return nil, ErrUnsafe
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, errRead
	}
	if len(data) > maxFileSize {
		if name == stateName {
			return nil, ErrCorrupt
		}
		return nil, errConfig
	}
	return data, nil
}

// The caller holds the directory write lock. A failure before rename leaves
// the previous file intact. Closing the descriptor releases the lock.
func atomicWrite(dir int, name string, data []byte, mode uint32) error {
	tmp := ".pending-" + rand.Text()
	fd, err := syscall.Openat(dir, tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return errWrite
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer func() {
		if tmp != "" {
			syscall.Unlinkat(dir, tmp)
		}
	}()
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(os.FileMode(mode))
	}
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil {
		return errWrite
	}
	if syscall.Renameat(dir, tmp, dir, name) != nil {
		return errWrite
	}
	tmp = ""
	if syscall.Fsync(dir) != nil {
		return ErrSync
	}
	return nil
}
