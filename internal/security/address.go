package security

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	dnsLabel   = regexp.MustCompile("^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
	allDigits  = regexp.MustCompile("^[0-9.]+$")
	prefixPart = regexp.MustCompile("^[A-Za-z0-9._~-]+$")
)

// ValidAddress checks production master and relay addresses. Plain HTTP is
// reserved for isolated transport tests and never accepted from disk.
func ValidAddress(raw string) bool {
	if len(raw) > 2048 || !strings.HasPrefix(raw, "https://") || strings.ContainsAny(raw, "?#%\\") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Unmap().IsUnspecified() || ip.IsMulticast() || ip.Is6() != strings.HasPrefix(u.Host, "[") {
			return false
		}
	} else {
		name := strings.TrimSuffix(host, ".")
		if len(name) > 253 || allDigits.MatchString(name) || strings.ContainsAny(u.Host, "[]") {
			return false
		}
		for label := range strings.SplitSeq(name, ".") {
			if !dnsLabel.MatchString(label) {
				return false
			}
		}
	}
	if u.Path != "" && u.Path != "/" {
		path := strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"), "/")
		for part := range strings.SplitSeq(path, "/") {
			if !prefixPart.MatchString(part) || part == "." || part == ".." {
				return false
			}
		}
	}
	return true
}
