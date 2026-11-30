package config

import (
	"reflect"
	"testing"
	"time"

	"github.com/derN3rd/agent-keepassxc/internal/kpxc"
	"github.com/zalando/go-keyring"
)

func sample() []kpxc.Association {
	return []kpxc.Association{{Name: "akpxc", ID: "id1", IDKey: []byte{1, 2, 3}, DBHash: "h", Created: time.Unix(1700000000, 0).UTC()}}
}

func roundTrip(t *testing.T, s AssocStore) {
	got, err := s.Load()
	if err != nil || len(got) != 0 {
		t.Fatalf("empty load: %v %v", got, err)
	}
	if err := s.Save(sample()); err != nil {
		t.Fatal(err)
	}
	got, err = s.Load()
	if err != nil || !reflect.DeepEqual(got, sample()) {
		t.Fatalf("got %+v %v", got, err)
	}
	got[0].IDKey[0] = 99
	again, _ := s.Load()
	if again[0].IDKey[0] != 1 {
		t.Fatal("store returned aliased data")
	}
}

func TestAssocRoundTrip(t *testing.T) { roundTrip(t, MemStore()) }

func TestKeyringRoundTrip(t *testing.T) {
	keyring.MockInit()
	roundTrip(t, KeyringStore())
}
