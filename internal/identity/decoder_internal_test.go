package identity

import (
	"io"
	"testing"

	"github.com/charmbracelet/log"

	"github.com/untcha/age-plugin-onepassword/internal/onepassword/fake"
	"github.com/untcha/age-plugin-onepassword/internal/testutil"
)

func TestDecoderCloseZeroesKeys(t *testing.T) {
	k := testutil.Ed25519(t)
	c := &fake.Client{Keys: []fake.Key{k.FakeKey("v1", "Private", "i1", "target")}}
	d := NewDecoder(t.Context(), c, log.New(io.Discard))
	key, err := d.privateKey("v1", "i1")
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	for _, b := range key {
		if b != 0 {
			t.Fatal("cached key not zeroed")
		}
	}
	if len(d.cache) != 0 {
		t.Fatalf("cache entries = %d, want 0", len(d.cache))
	}
}
