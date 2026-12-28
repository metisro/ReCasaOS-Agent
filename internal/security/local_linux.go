package security

import (
	"path/filepath"
	"syscall"
)

// Local endpoints are fixed by the agent. Root and the system package
// manager remain trusted. Never follow a symlink in a helper path.
func PrivateHelper(path string) bool {
	switch path {
	case "/usr/local/sbin/recasaos-agent-power", "/usr/local/sbin/recasaos-agent-apt":
		return trustedEndpoint(path, syscall.S_IFREG, syscall.Lstat)
	}
	return false
}

// Docker's standard /var/run alias resolves to /run on the target.
// Check the actual socket and all parent directories before each dial.
func DockerSocket(path string) bool {
	if path != "/var/run/docker.sock" {
		return false
	}
	parent, err := filepath.EvalSymlinks("/var/run")
	if err != nil || (parent != "/run" && parent != "/var/run") {
		return false
	}
	return trustedEndpoint(parent+"/docker.sock", syscall.S_IFSOCK, syscall.Lstat)
}

func trustedEndpoint(path string, kind uint32, stat func(string, *syscall.Stat_t) error) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	var st syscall.Stat_t
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if stat(dir, &st) != nil || st.Uid != 0 || st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Mode&0022 != 0 {
			return false
		}
		if dir == "/" {
			break
		}
	}
	if stat(path, &st) != nil || st.Uid != 0 || st.Nlink != 1 || st.Mode&syscall.S_IFMT != kind {
		return false
	}
	switch kind {
	case syscall.S_IFREG:
		return st.Mode&07777 == 0700
	case syscall.S_IFSOCK:
		return st.Mode&0002 == 0
	}
	return false
}
