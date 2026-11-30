//go:build windows

package config

import "os"

// ponytail: ownership check not implemented; the config is ignored on Windows until it is.
func checkTrust(string, os.FileInfo) string {
	return "admin config not supported on Windows yet"
}
