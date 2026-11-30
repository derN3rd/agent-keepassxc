// Package config holds the admin config (the only source of security
// settings) and the KeePassXC association store.
package config

import (
	"fmt"
	"io"
	"os"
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
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return Defaults(), nil
	}
	// Open once, check the open fd, read the same fd: no check-then-swap window.
	f, w := openTrusted(path, checkOwner)
	if w != "" {
		return Defaults(), []string{w}
	}
	defer f.Close()
	var raw rawAdmin
	md, err := toml.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&raw)
	if err != nil {
		return Defaults(), []string{"invalid config: " + err.Error()}
	}
	// BurntSushi/toml matches keys case-insensitively; only exact names count.
	exact := map[string]bool{}
	var ws []string
	for _, k := range md.Keys() {
		switch n := k.String(); n {
		case "SUPER_DANGEROUS_SKIP_APPROVAL", "max_ttl", "search_grant":
			exact[n] = true
		default:
			ws = append(ws, "unknown key "+n)
		}
	}
	a := Defaults()
	a.SkipApproval = raw.SkipApproval && exact["SUPER_DANGEROUS_SKIP_APPROVAL"]
	if !exact["max_ttl"] {
		raw.MaxTTL = ""
	}
	if !exact["search_grant"] {
		raw.SearchGrant = ""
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
