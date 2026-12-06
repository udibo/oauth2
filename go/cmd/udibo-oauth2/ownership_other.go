//go:build !unix

package main

import "os"

func ownershipChanged(_, _ os.FileInfo) bool { return false }
