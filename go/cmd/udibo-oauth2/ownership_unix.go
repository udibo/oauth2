//go:build unix

package main

import (
	"os"
	"syscall"
)

func ownershipChanged(before, after os.FileInfo) bool {
	a, ok := before.Sys().(*syscall.Stat_t)
	b, other := after.Sys().(*syscall.Stat_t)
	return ok && other && (a.Uid != b.Uid || a.Gid != b.Gid)
}
