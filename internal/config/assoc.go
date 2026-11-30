package config

import (
	"encoding/json"
	"errors"
	"sync"

	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
	"github.com/zalando/go-keyring"
)

// AssocStore persists KeePassXC associations (the IDKey is a secret).
type AssocStore interface {
	Load() ([]kpxc.Association, error)
	Save([]kpxc.Association) error
}

const (
	keyringService = "agent-keepassxc"
	keyringUser    = "associations"
)

type keyringStore struct{}

func KeyringStore() AssocStore { return keyringStore{} }

func (keyringStore) Load() ([]kpxc.Association, error) {
	v, err := keyring.Get(keyringService, keyringUser)
	if errors.Is(err, keyring.ErrNotFound) {
		return []kpxc.Association{}, nil
	}
	if err != nil {
		return nil, err
	}
	var as []kpxc.Association
	if err := json.Unmarshal([]byte(v), &as); err != nil {
		return nil, errors.New("association store is corrupt") // no value echoed
	}
	return as, nil
}

func (keyringStore) Save(as []kpxc.Association) error {
	b, err := json.Marshal(as)
	if err != nil {
		return err
	}
	return keyring.Set(keyringService, keyringUser, string(b))
}

type memStore struct {
	mu sync.Mutex
	as []kpxc.Association
}

func MemStore() AssocStore { return &memStore{} }

func clone(as []kpxc.Association) []kpxc.Association {
	out := make([]kpxc.Association, len(as))
	for i, a := range as {
		out[i] = a
		out[i].IDKey = append([]byte(nil), a.IDKey...)
	}
	return out
}

func (m *memStore) Load() ([]kpxc.Association, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return clone(m.as), nil
}

func (m *memStore) Save(as []kpxc.Association) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.as = clone(as)
	return nil
}
