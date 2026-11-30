// Package run parses secret bindings and expands placeholders in arguments.
package run

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Binding maps an environment name to one field of one KeePassXC entry.
type Binding struct{ Name, Ref, Field string }

// ErrUnknownPlaceholder is returned by Expand for a {{NAME}} with no secret.
var ErrUnknownPlaceholder = errors.New("unknown placeholder")

var (
	nameRe        = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	placeholderRe = regexp.MustCompile(`\{\{([A-Z_][A-Z0-9_]*)\}\}`)
	reserved      = map[string]bool{"PATH": true, "HOME": true, "USER": true, "SHELL": true, "TMPDIR": true, "IFS": true, "PWD": true}
)

// ValidateName checks an env name against the allowed pattern and the reserved list.
func ValidateName(name string) error {
	switch {
	case !nameRe.MatchString(name):
		return fmt.Errorf("invalid name %q: use A-Z, 0-9 and _, not starting with a digit", name)
	case reserved[name] || strings.HasPrefix(name, "LD_") || strings.HasPrefix(name, "DYLD_"):
		return fmt.Errorf("name %q is reserved: choose another name", name)
	}
	return nil
}

// ParseBinding parses NAME=REF:FIELD, splitting at the first "=" and the last ":".
func ParseBinding(s string) (Binding, error) {
	name, rest, ok := strings.Cut(s, "=")
	if !ok {
		return Binding{}, fmt.Errorf("binding %q: expected NAME=REF:FIELD", s)
	}
	i := strings.LastIndex(rest, ":")
	if i < 0 {
		return Binding{}, fmt.Errorf("binding %q: expected NAME=REF:FIELD", s)
	}
	ref, field := strings.TrimPrefix(rest[:i], "/"), rest[i+1:]
	if name == "" || ref == "" || field == "" {
		return Binding{}, fmt.Errorf("binding %q: NAME, REF and FIELD must not be empty", s)
	}
	if err := ValidateName(name); err != nil {
		return Binding{}, fmt.Errorf("binding %q: %w", s, err)
	}
	return Binding{name, ref, field}, nil
}

// Expand returns a copy of args with every {{NAME}} replaced by its secret.
func Expand(args []string, secrets map[string][]byte) ([]string, error) {
	out := make([]string, len(args))
	for i, a := range args {
		var unknown string
		out[i] = placeholderRe.ReplaceAllStringFunc(a, func(m string) string {
			v, ok := secrets[m[2:len(m)-2]]
			if !ok && unknown == "" {
				unknown = m[2 : len(m)-2]
			}
			return string(v)
		})
		if unknown != "" {
			return nil, fmt.Errorf("%w {{%s}}: bind it with akpxc env first", ErrUnknownPlaceholder, unknown)
		}
	}
	return out, nil
}
