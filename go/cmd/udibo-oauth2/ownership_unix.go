//go:build unix

package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
)

func changedPermissions(before, after os.FileInfo) string {
	a, ok := before.Sys().(*syscall.Stat_t)
	b, other := after.Sys().(*syscall.Stat_t)
	if !ok || !other {
		return ""
	}
	var changed []string
	if a.Uid != b.Uid {
		changed = append(changed, fmt.Sprintf("owner %d", a.Uid))
	}
	if a.Gid != b.Gid {
		changed = append(changed, fmt.Sprintf("group %d", a.Gid))
	}
	if a.Mode&0o7777 != b.Mode&0o7777 {
		changed = append(changed, fmt.Sprintf("mode %o", a.Mode&0o7777))
	}
	return strings.Join(changed, ", ")
}
