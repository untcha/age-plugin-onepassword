package identity

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	ageplugin "filippo.io/age/plugin"
	"golang.org/x/crypto/ssh"

	"github.com/untcha/age-plugin-onepassword/internal/onepassword"
)

// PluginName is the age plugin name: binary age-plugin-onepassword, `age -j onepassword`.
const PluginName = "onepassword"

// Version bytes of the pinned identity payloads.
const (
	payloadV1 byte = 0x01 // SSH Key item
	payloadV2 byte = 0x02 // age/pq Password item
)

// Pin identifies exactly one SSH Key item in 1Password. It holds no secrets.
type Pin struct {
	VaultID string
	ItemID  string
	PubKey  ssh.PublicKey
}

// AgePin identifies one age/pq Password item. It holds no secrets.
type AgePin struct {
	VaultID       string
	ItemID        string
	RecipientHash [sha256.Size]byte // RecipientHash of the item's age1pq1… recipient
}

// Payload is a decoded identity payload. Both nil is the default identity.
type Payload struct {
	SSH *Pin
	Age *AgePin
}

// RecipientHash returns the SHA-256 of a canonical (lowercase) recipient string.
func RecipientHash(recipient string) [sha256.Size]byte {
	return sha256.Sum256([]byte(recipient))
}

// EncodeDefault returns the default identity (empty payload). It matches any
// SSH key in 1Password and is equivalent to `age -j onepassword`.
func EncodeDefault() string {
	return ageplugin.EncodeIdentity(PluginName, nil)
}

// EncodePinned returns the identity string for p.
//
// Payload v1: version byte, then vault ID, item ID and SSH wire-format public
// key, each prefixed with a big-endian uint16 length.
func EncodePinned(p Pin) (string, error) {
	if err := p.validate(); err != nil {
		return "", err
	}
	return encodeFields(payloadV1, []byte(p.VaultID), []byte(p.ItemID), p.PubKey.Marshal())
}

// EncodeAgePinned returns the identity string for p.
//
// Payload v2: version byte, then vault ID, item ID and the 32-byte recipient
// hash, each prefixed with a big-endian uint16 length.
func EncodeAgePinned(p AgePin) (string, error) {
	if err := validateIDs(p.VaultID, p.ItemID); err != nil {
		return "", err
	}
	return encodeFields(payloadV2, []byte(p.VaultID), []byte(p.ItemID), p.RecipientHash[:])
}

func encodeFields(version byte, fields ...[]byte) (string, error) {
	b := []byte{version}
	for _, f := range fields {
		if len(f) > math.MaxUint16 {
			return "", fmt.Errorf("pin: field of %d bytes too long", len(f))
		}
		b = binary.BigEndian.AppendUint16(
			b,
			uint16(len(f)), //nolint:gosec // G115: bounded by the MaxUint16 check above.
		)
		b = append(b, f...)
	}
	return ageplugin.EncodeIdentity(PluginName, b), nil
}

// DecodePayload parses an identity payload. An empty payload is the default
// identity and returns an empty Payload.
func DecodePayload(data []byte) (Payload, error) {
	if len(data) == 0 {
		return Payload{}, nil
	}
	version := data[0]
	if version != payloadV1 && version != payloadV2 {
		return Payload{}, fmt.Errorf("identity payload: unsupported version %d", version)
	}
	rest := data[1:]
	var fields [3][]byte
	for i := range fields {
		var err error
		if fields[i], rest, err = readField(rest); err != nil {
			return Payload{}, fmt.Errorf("identity payload: %w", err)
		}
	}
	if len(rest) != 0 {
		return Payload{}, fmt.Errorf("identity payload: %d trailing bytes", len(rest))
	}
	if version == payloadV2 {
		p, err := decodeAgePin(fields)
		if err != nil {
			return Payload{}, fmt.Errorf("identity payload: %w", err)
		}
		return Payload{Age: p}, nil
	}
	pk, err := ssh.ParsePublicKey(fields[2])
	if err != nil {
		return Payload{}, fmt.Errorf("identity payload: public key: %w", err)
	}
	p := &Pin{VaultID: string(fields[0]), ItemID: string(fields[1]), PubKey: pk}
	if err := p.validate(); err != nil {
		return Payload{}, fmt.Errorf("identity payload: %w", err)
	}
	return Payload{SSH: p}, nil
}

func decodeAgePin(fields [3][]byte) (*AgePin, error) {
	if len(fields[2]) != sha256.Size {
		return nil, fmt.Errorf("recipient hash of %d bytes, want %d", len(fields[2]), sha256.Size)
	}
	p := &AgePin{VaultID: string(fields[0]), ItemID: string(fields[1]), RecipientHash: [sha256.Size]byte(fields[2])}
	if err := validateIDs(p.VaultID, p.ItemID); err != nil {
		return nil, err
	}
	return p, nil
}

func validateIDs(vaultID, itemID string) error {
	if !onepassword.ValidID(vaultID) {
		return fmt.Errorf("pin: invalid vault ID %q", vaultID)
	}
	if !onepassword.ValidID(itemID) {
		return fmt.Errorf("pin: invalid item ID %q", itemID)
	}
	return nil
}

func (p Pin) validate() error {
	if err := validateIDs(p.VaultID, p.ItemID); err != nil {
		return err
	}
	if p.PubKey == nil {
		return errors.New("pin: missing public key")
	}
	if t := p.PubKey.Type(); t != ssh.KeyAlgoED25519 && t != ssh.KeyAlgoRSA {
		return fmt.Errorf("pin: unsupported key type %s", t)
	}
	return nil
}

func readField(b []byte) (field, rest []byte, err error) {
	if len(b) < 2 {
		return nil, nil, errors.New("truncated field length")
	}
	n := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	if n == 0 {
		return nil, nil, errors.New("empty field")
	}
	if len(b) < n {
		return nil, nil, errors.New("truncated field")
	}
	return b[:n], b[n:], nil
}
