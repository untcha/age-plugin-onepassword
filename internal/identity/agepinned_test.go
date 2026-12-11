package identity_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
	ageplugin "filippo.io/age/plugin"
	"github.com/charmbracelet/log"

	"github.com/untcha/age-plugin-onepassword/internal/identity"
	"github.com/untcha/age-plugin-onepassword/internal/onepassword"
	"github.com/untcha/age-plugin-onepassword/internal/onepassword/fake"
	"github.com/untcha/age-plugin-onepassword/internal/testutil"
)

func ageKey(id *age.HybridIdentity, vaultID, itemID string) fake.AgeKey {
	return fake.AgeKey{
		Item:      onepassword.Item{ID: itemID, Title: itemID, VaultID: vaultID, VaultName: "Private"},
		Recipient: []byte(id.Recipient().String()),
		Secret:    []byte(id.String()),
	}
}

func agePinnedIdentity(t *testing.T, d *identity.Decoder, recipient, vaultID, itemID string) age.Identity {
	t.Helper()
	s, err := identity.EncodeAgePinned(identity.AgePin{
		VaultID: vaultID, ItemID: itemID, RecipientHash: identity.RecipientHash(recipient),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, data, err := ageplugin.ParseIdentity(s)
	if err != nil {
		t.Fatal(err)
	}
	id, err := d.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAgePinnedUnwrap(t *testing.T) {
	pinned, other := testutil.AgePQ(t), testutil.AgePQ(t)
	ssh := testutil.Ed25519(t)
	rec := pinned.Recipient().String()
	tests := []struct {
		name      string
		stanzas   []*age.Stanza
		wantKey   bool
		wantCalls []string
	}{
		{
			"matching PQ stanza",
			testutil.Wrap(t, testutil.FileKey(), pinned.Recipient()),
			true,
			[]string{"secret v1/pq"},
		},
		{
			"PQ stanza among SSH stanzas",
			testutil.Wrap(t, testutil.FileKey(), ssh.Recipient, pinned.Recipient()),
			true,
			[]string{"secret v1/pq"},
		},
		{"only SSH stanzas", testutil.Wrap(t, testutil.FileKey(), ssh.Recipient), false, nil},
		{
			"PQ stanza for another key",
			testutil.Wrap(t, testutil.FileKey(), other.Recipient()),
			false,
			[]string{"secret v1/pq"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &fake.Client{AgeKeys: []fake.AgeKey{ageKey(pinned, "v1", "pq")}}
			got, err := agePinnedIdentity(t, newDecoder(t, c), rec, "v1", "pq").Unwrap(tt.stanzas)
			if tt.wantKey {
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, testutil.FileKey()) {
					t.Fatalf("file key = %x", got)
				}
			} else if !errors.Is(err, age.ErrIncorrectIdentity) {
				t.Fatalf("err = %v, want ErrIncorrectIdentity", err)
			}
			if !slices.Equal(c.Calls(), tt.wantCalls) {
				t.Fatalf("calls = %v, want %v", c.Calls(), tt.wantCalls)
			}
		})
	}
}

func TestAgePinnedRecipientMismatch(t *testing.T) {
	pinned, swapped := testutil.AgePQ(t), testutil.AgePQ(t)
	c := &fake.Client{AgeKeys: []fake.AgeKey{ageKey(swapped, "v1", "pq")}}
	stanzas := testutil.Wrap(t, testutil.FileKey(), pinned.Recipient())
	_, err := agePinnedIdentity(t, newDecoder(t, c), pinned.Recipient().String(), "v1", "pq").Unwrap(stanzas)
	if err == nil || !strings.Contains(err.Error(), "does not match pinned recipient") {
		t.Fatalf("err = %v, want 'does not match pinned recipient'", err)
	}
	if errors.Is(err, age.ErrIncorrectIdentity) {
		t.Fatal("mismatch must be a hard error, not ErrIncorrectIdentity")
	}
}

func TestAgePinnedBadSecret(t *testing.T) {
	pinned := testutil.AgePQ(t)
	stanzas := testutil.Wrap(t, testutil.FileKey(), pinned.Recipient())
	legacy, err := age.GenerateX25519Identity() //nolint:staticcheck // SA1019: a non-PQ key on purpose.
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"garbage", legacy.String()} {
		c := &fake.Client{AgeKeys: []fake.AgeKey{{
			Item:   onepassword.Item{ID: "pq", Title: "pq", VaultID: "v1", VaultName: "Private"},
			Secret: []byte(secret),
		}}}
		_, err := agePinnedIdentity(t, newDecoder(t, c), pinned.Recipient().String(), "v1", "pq").Unwrap(stanzas)
		if err == nil || !strings.Contains(err.Error(), "v1/pq") {
			t.Fatalf("secret %.10s…: err = %v, want error naming the item", secret, err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaks the secret: %v", err)
		}
	}
}

func TestAgePinnedItemMissing(t *testing.T) {
	pinned := testutil.AgePQ(t)
	c := &fake.Client{}
	var logs bytes.Buffer
	d := identity.NewDecoder(t.Context(), c, log.New(&logs))
	stanzas := testutil.Wrap(t, testutil.FileKey(), pinned.Recipient())
	_, err := agePinnedIdentity(t, d, pinned.Recipient().String(), "v1", "pq").Unwrap(stanzas)
	if !errors.Is(err, age.ErrIncorrectIdentity) {
		t.Fatalf("err = %v, want ErrIncorrectIdentity so age tries the next identity", err)
	}
	if !strings.Contains(logs.String(), "regenerate the identity") {
		t.Fatalf("logs = %q, want a 'regenerate the identity' warning", logs.String())
	}
	if want := []string{"secret v1/pq"}; !slices.Equal(c.Calls(), want) {
		t.Fatalf("calls = %v, want %v", c.Calls(), want)
	}
}

// recordingClient keeps the secrets it hands out, to check they are zeroed.
type recordingClient struct {
	*fake.Client
	secrets [][]byte
}

func (c *recordingClient) AgeSecretKey(ctx context.Context, vaultID, itemID string) ([]byte, error) {
	s, err := c.Client.AgeSecretKey(ctx, vaultID, itemID)
	c.secrets = append(c.secrets, s)
	return s, err
}

func TestAgePinnedZeroesSecret(t *testing.T) {
	id := testutil.AgePQ(t)
	c := &recordingClient{Client: &fake.Client{AgeKeys: []fake.AgeKey{ageKey(id, "v1", "pq")}}}
	d := identity.NewDecoder(t.Context(), c, log.New(io.Discard))
	stanzas := testutil.Wrap(t, testutil.FileKey(), id.Recipient())
	if _, err := agePinnedIdentity(t, d, id.Recipient().String(), "v1", "pq").Unwrap(stanzas); err != nil {
		t.Fatal(err)
	}
	if len(c.secrets) != 1 || len(c.secrets[0]) == 0 ||
		bytes.ContainsFunc(c.secrets[0], func(r rune) bool { return r != 0 }) {
		t.Fatalf("secret not zeroed after unwrap: %d reads", len(c.secrets))
	}
}
