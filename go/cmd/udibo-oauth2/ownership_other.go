//go:build !unix

package main

import "os"

func changedPermissions(_, _ os.FileInfo) string { return "" }
