package security

import (
	"syscall"
	"testing"
)

func TestLocalEndpointPolicy(t *testing.T) {
	const path = "/usr/local/sbin/fixture"
	for _, tc := range []struct {
		name            string
		kind, mode, uid uint32
		links           uint64
		parent          uint32
		want            bool
	}{
		{"private", syscall.S_IFREG, syscall.S_IFREG | 0700, 0, 1, 0755, true},
		{"nonroot", syscall.S_IFREG, syscall.S_IFREG | 0700, 1, 1, 0755, false},
		{"special", syscall.S_IFREG, syscall.S_IFREG | 04700, 0, 1, 0755, false},
		{"exposed", syscall.S_IFREG, syscall.S_IFREG | 0755, 0, 1, 0755, false},
		{"multiple links", syscall.S_IFREG, syscall.S_IFREG | 0700, 0, 2, 0755, false},
		{"writable parent", syscall.S_IFREG, syscall.S_IFREG | 0700, 0, 1, 0775, false},
		{"socket", syscall.S_IFSOCK, syscall.S_IFSOCK | 0660, 0, 1, 0755, true},
		{"writable socket", syscall.S_IFSOCK, syscall.S_IFSOCK | 0666, 0, 1, 0755, false},
		{"symlink", syscall.S_IFSOCK, syscall.S_IFLNK | 0777, 0, 1, 0755, false},
		{"nonroot socket", syscall.S_IFSOCK, syscall.S_IFSOCK | 0660, 1, 1, 0755, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stat := func(name string, st *syscall.Stat_t) error {
				*st = syscall.Stat_t{}
				if name == path {
					st.Mode, st.Uid = tc.mode, tc.uid
					if tc.links == 1 {
						st.Nlink = 1
					} else {
						st.Nlink = 2
					}
				} else {
					st.Mode = syscall.S_IFDIR | tc.parent
				}
				return nil
			}
			if trustedEndpoint(path, tc.kind, stat) != tc.want {
				t.Fatal("incorrect endpoint decision")
			}
		})
	}
	if DockerSocket("/tmp/alternate.sock") || PrivateHelper(path) {
		t.Fatal("arbitrary endpoint accepted")
	}
}
