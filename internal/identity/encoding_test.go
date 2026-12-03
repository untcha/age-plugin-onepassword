package identity_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"testing"

	ageplugin "filippo.io/age/plugin"
	"golang.org/x/crypto/ssh"

	"github.com/untcha/age-plugin-onepassword/internal/identity"
	"github.com/untcha/age-plugin-onepassword/internal/testutil"
)

func TestEncodeDefault(t *testing.T) {
	const want = "AGE-PLUGIN-ONEPASSWORD-10K6MQ2"
	if got := identity.EncodeDefault(); got != want {
		t.Fatalf("EncodeDefault() = %q, want %q", got, want)
	}
	name, data, err := ageplugin.ParseIdentity(want)
	if err != nil || name != identity.PluginName {
		t.Fatalf("ParseIdentity = %q, %v", name, err)
	}
	p, err := identity.DecodePayload(data)
	if err != nil || p.SSH != nil || p.Age != nil {
		t.Fatalf("DecodePayload(default) = %+v, %v; want empty Payload", p, err)
	}
}

func TestPinnedRoundTrip(t *testing.T) {
	for _, k := range []testutil.Key{testutil.Ed25519(t), testutil.RSA(t)} {
		in := identity.Pin{VaultID: "vault1", ItemID: "item1", PubKey: k.PublicKey}
		s, err := identity.EncodePinned(in)
		if err != nil {
			t.Fatal(err)
		}
		_, data, err := ageplugin.ParseIdentity(s)
		if err != nil {
			t.Fatal(err)
		}
		p, err := identity.DecodePayload(data)
		if err != nil {
			t.Fatal(err)
		}
		out := p.SSH
		if out == nil || p.Age != nil {
			t.Fatalf("payload = %+v, want SSH pin only", p)
		}
		if out.VaultID != in.VaultID || out.ItemID != in.ItemID ||
			!bytes.Equal(out.PubKey.Marshal(), in.PubKey.Marshal()) {
			t.Fatalf("round trip = %+v, want %+v", out, in)
		}
	}
}

func TestEncodePinnedRejectsInvalid(t *testing.T) {
	pub := testutil.Ed25519(t).PublicKey
	tests := map[string]identity.Pin{
		"empty vault ID":    {VaultID: "", ItemID: "i", PubKey: pub},
		"slash in item ID":  {VaultID: "v", ItemID: "a/b", PubKey: pub},
		"missing publickey": {VaultID: "v", ItemID: "i"},
	}
	for name, p := range tests {
		if _, err := identity.EncodePinned(p); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestDecodePayloadErrors(t *testing.T) {
	pub := testutil.Ed25519(t).PublicKey.Marshal()
	hash := identity.RecipientHash("age1pq1example")
	tests := []struct {
		name string
		data []byte
	}{
		{"unknown version", payload(3, []byte("v"), []byte("i"), pub)},
		{"v2 short hash", payload(2, []byte("v"), []byte("i"), hash[:31])},
		{"v2 long hash", payload(2, []byte("v"), []byte("i"), append(hash[:], 0))},
		{"v2 missing hash", payload(2, []byte("v"), []byte("i"))},
		{"v2 trailing bytes", append(payload(2, []byte("v"), []byte("i"), hash[:]), 0xff)},
		{"v2 invalid vault ID", payload(2, []byte("a/b"), []byte("i"), hash[:])},
		{"v2 invalid item ID", payload(2, []byte("v"), []byte("../i"), hash[:])},
		{"missing fields", payload(1, []byte("v"))},
		{"truncated length", []byte{1, 0}},
		{"truncated field", []byte{1, 0, 5, 'a'}},
		{"empty field", payload(1, []byte{}, []byte("i"), pub)},
		{"trailing bytes", append(payload(1, []byte("v"), []byte("i"), pub), 0xff)},
		{"invalid vault ID", payload(1, []byte("../x"), []byte("i"), pub)},
		{"oversized item ID", payload(1, []byte("v"), bytes.Repeat([]byte("a"), 300), pub)},
		{"garbage public key", payload(1, []byte("v"), []byte("i"), []byte("nope"))},
		{"unsupported key type", payload(1, []byte("v"), []byte("i"), ecdsaPub(t))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := identity.DecodePayload(tt.data); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

// payload builds a raw pinned payload: version, then uint16-length-prefixed fields.
func payload(version byte, fields ...[]byte) []byte {
	out := []byte{version}
	for _, f := range fields {
		out = binary.BigEndian.AppendUint16(out, uint16(len(f))) //nolint:gosec // G115: test fields are < 64 KiB.
		out = append(out, f...)
	}
	return out
}

func ecdsaPub(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub.Marshal()
}

func TestAgePinnedRoundTrip(t *testing.T) {
	rec := testutil.AgePQ(t).Recipient().String()
	in := identity.AgePin{VaultID: "vault1", ItemID: "item1", RecipientHash: identity.RecipientHash(rec)}
	s, err := identity.EncodeAgePinned(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s, "AGE-PLUGIN-ONEPASSWORD-1") || len(s) >= 200 {
		t.Fatalf("identity = %q (%d chars), want AGE-PLUGIN-ONEPASSWORD-1… under 200", s, len(s))
	}
	_, data, err := ageplugin.ParseIdentity(s)
	if err != nil {
		t.Fatal(err)
	}
	p, err := identity.DecodePayload(data)
	if err != nil {
		t.Fatal(err)
	}
	if p.SSH != nil || p.Age == nil || *p.Age != in {
		t.Fatalf("payload = %+v, want Age pin %+v", p, in)
	}
}

func TestRecipientHash(t *testing.T) {
	if identity.RecipientHash("age1pq1a") == identity.RecipientHash("age1pq1b") {
		t.Fatal("different recipients hash equal")
	}
	if identity.RecipientHash("age1pq1a") != sha256.Sum256([]byte("age1pq1a")) {
		t.Fatal("RecipientHash is not SHA-256 of the recipient string")
	}
}

func TestEncodeAgePinnedRejectsInvalid(t *testing.T) {
	for name, p := range map[string]identity.AgePin{
		"empty vault ID":   {ItemID: "i"},
		"slash in item ID": {VaultID: "v", ItemID: "a/b"},
	} {
		if _, err := identity.EncodeAgePinned(p); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
