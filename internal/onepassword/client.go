// Package onepassword is the boundary to 1Password. Callers depend on Client;
// OpClient implements it with the op CLI.
package onepassword

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// maxIDLength bounds vault and item IDs (1Password IDs are 26 characters).
const maxIDLength = 255

// ErrNotFound reports a vault or item that does not exist.
var ErrNotFound = errors.New("1password: item not found")

// SSHKeyItem is the metadata of an SSH Key item. It never holds secrets.
type SSHKeyItem struct {
	ID          string
	Title       string
	VaultID     string
	VaultName   string
	Fingerprint string // "SHA256:<base64>", as reported by 1Password
}

// AgeKeyTag marks Password items that hold a post-quantum age key.
const AgeKeyTag = "age/pq"

// ItemKind tells which kind of key a resolved item holds.
type ItemKind string

const (
	KindSSHKey ItemKind = "ssh"    // SSH Key item
	KindAgePQ  ItemKind = "age-pq" // Password item tagged AgeKeyTag
)

// Item is the metadata of a resolved item. It never holds secrets.
type Item struct {
	Kind      ItemKind
	ID        string
	Title     string
	VaultID   string
	VaultName string
}

// Client is the subset of 1Password the plugin needs.
type Client interface {
	// ListSSHKeys returns metadata of SSH Key items. No secrets.
	ListSSHKeys(ctx context.Context) ([]SSHKeyItem, error)
	// ListAgeKeys returns metadata of Password items tagged AgeKeyTag. No secrets.
	ListAgeKeys(ctx context.Context) ([]Item, error)
	// ResolveItem looks up one SSH Key or age key item by vault and item (name or ID).
	ResolveItem(ctx context.Context, vault, item string) (Item, error)
	// PublicKey returns the item's public key in authorized_keys format.
	PublicKey(ctx context.Context, vaultID, itemID string) ([]byte, error)
	// PrivateKey returns the item's private key in OpenSSH format.
	PrivateKey(ctx context.Context, vaultID, itemID string) ([]byte, error)
	// AgeRecipient returns the item's "recipient" field (age1pq1…).
	AgeRecipient(ctx context.Context, vaultID, itemID string) ([]byte, error)
	// AgeSecretKey returns the item's "password" field (AGE-SECRET-KEY-PQ-1…).
	AgeSecretKey(ctx context.Context, vaultID, itemID string) ([]byte, error)
}

// ValidID reports whether s is a plausible 1Password vault or item ID:
// 1..255 ASCII letters or digits. It keeps untrusted IDs out of op:// references.
func ValidID(s string) bool {
	if s == "" || len(s) > maxIDLength {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// ParseItemRef parses "op://<vault>/<item>" into vault and item (names or IDs).
// Only the first "/" splits, so item titles may contain "/" (as printed by
// the recipients command); vault names may not.
func ParseItemRef(ref string) (vault, item string, err error) {
	rest, ok := strings.CutPrefix(ref, "op://")
	if !ok {
		return "", "", fmt.Errorf("item reference %q: must start with op://", ref)
	}
	vault, item, ok = strings.Cut(rest, "/")
	if !ok || vault == "" || item == "" {
		return "", "", fmt.Errorf("item reference %q: want op://<vault>/<item>", ref)
	}
	return vault, item, nil
}
