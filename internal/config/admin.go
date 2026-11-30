// Package config holds the admin config (the only source of security
// settings) and the KeePassXC association store.
package config

import (
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/BurntSushi/toml"
)

const AdminPath = "/etc/agent-keepassxc/config.toml"

const maxLimit = 24 * time.Hour

// Admin holds the settings only the root-owned config may change.
type Admin struct {
	SkipApproval bool
	MaxTTL       time.Duration
	SearchGrant  time.Duration
}

func Defaults() Admin {
	return Admin{MaxTTL: 60 * time.Minute, SearchGrant: 5 * time.Minute}
}

// LoadAdmin reads path. On any trust problem it returns Defaults() and a warning.
func LoadAdmin(path string) (Admin, []string) { return loadAdmin(path, true) }

type rawAdmin struct {
	SkipApproval bool   `toml:"SUPER_DANGEROUS_SKIP_APPROVAL"`
	MaxTTL       string `toml:"max_ttl"`
	SearchGrant  string `toml:"search_grant"`
}

func loadAdmin(path string, checkOwner bool) (Admin, []string) {
	fi, err := os.Lstat(path) // Lstat: never follow a symlink
	if os.IsNotExist(err) {
		return Defaults(), nil
	}
	if err != nil {
		return Defaults(), []string{fmt.Sprintf("admin config %s: %v", path, err)}
	}
	if checkOwner {
		if w := checkTrust(path, fi); w != "" {
			return Defaults(), []string{w}
		}
	}
	var raw rawAdmin
	md, err := toml.DecodeFile(path, &raw)
	if err != nil {
		return Defaults(), []string{"invalid config: " + err.Error()}
	}
	a := Defaults()
	a.SkipApproval = raw.SkipApproval
	var ws []string
	var keys []string
	for _, k := range md.Undecoded() {
		keys = append(keys, k.String())
	}
	sort.Strings(keys)
	for _, k := range keys {
		ws = append(ws, "unknown key "+k)
	}
	set := func(name, val string, dst *time.Duration) {
		if val == "" {
			return
		}
		d, err := time.ParseDuration(val)
		if err != nil || d <= 0 || d > maxLimit {
			ws = append(ws, fmt.Sprintf("invalid %s %q: want a duration above 0 and at most 24h; using %s", name, val, *dst))
			return
		}
		*dst = d
	}
	set("max_ttl", raw.MaxTTL, &a.MaxTTL)
	set("search_grant", raw.SearchGrant, &a.SearchGrant)
	return a, ws
}
