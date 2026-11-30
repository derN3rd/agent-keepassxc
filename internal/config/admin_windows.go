//go:build windows

package config

import "os"

// ponytail: ownership check not implemented; the config is ignored on Windows until it is.
func openTrusted(path string, checkOwner bool) (*os.File, string) {
	if checkOwner {
		return nil, "admin config not supported on Windows yet"
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err.Error()
	}
	return f, ""
}
