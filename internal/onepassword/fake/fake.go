// Package fake provides an in-memory onepassword.Client for tests.
package fake

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/untcha/age-plugin-onepassword/internal/onepassword"
)

var _ onepassword.Client = (*Client)(nil)

// Key is one SSH Key item with its key material.
type Key struct {
	Item       onepassword.Item // Kind is set by the fake
	PublicKey  []byte
	PrivateKey []byte
}

// AgeKey is one age/pq Password item with its field values.
type AgeKey struct {
	Item      onepassword.Item // Kind is set by the fake
	Recipient []byte
	Secret    []byte
}

// Client serves Keys and AgeKeys and records every call. Not safe for concurrent use.
type Client struct {
	Keys    []Key
	AgeKeys []AgeKey
	Err     error // when set, every call fails with it
	calls   []string
}

func (c *Client) ListSSHKeys(_ context.Context) ([]onepassword.Item, error) {
	c.calls = append(c.calls, "list")
	if c.Err != nil {
		return nil, c.Err
	}
	items := make([]onepassword.Item, 0, len(c.Keys))
	for _, k := range c.Keys {
		it := k.Item
		it.Kind = onepassword.KindSSHKey
		items = append(items, it)
	}
	return items, nil
}

func (c *Client) ListAgeKeys(_ context.Context) ([]onepassword.Item, error) {
	c.calls = append(c.calls, "list-age")
	if c.Err != nil {
		return nil, c.Err
	}
	items := make([]onepassword.Item, 0, len(c.AgeKeys))
	for _, k := range c.AgeKeys {
		it := k.Item
		it.Kind = onepassword.KindAgePQ
		items = append(items, it)
	}
	return items, nil
}

func (c *Client) ResolveItem(_ context.Context, vault, item string) (onepassword.Item, error) {
	c.calls = append(c.calls, "resolve "+vault+"/"+item)
	if c.Err != nil {
		return onepassword.Item{}, c.Err
	}
	items := make([]onepassword.Item, 0, len(c.Keys)+len(c.AgeKeys))
	for _, k := range c.Keys {
		it := k.Item
		it.Kind, it.Fingerprint = onepassword.KindSSHKey, "" // like op item get: no fingerprint
		items = append(items, it)
	}
	for _, k := range c.AgeKeys {
		it := k.Item
		it.Kind = onepassword.KindAgePQ
		items = append(items, it)
	}
	for _, it := range items {
		if (it.VaultID == vault || it.VaultName == vault) && (it.ID == item || it.Title == item) {
			return it, nil
		}
	}
	return onepassword.Item{}, fmt.Errorf("resolve %s/%s: %w", vault, item, onepassword.ErrNotFound)
}

func (c *Client) PublicKey(_ context.Context, vaultID, itemID string) ([]byte, error) {
	c.calls = append(c.calls, "public "+vaultID+"/"+itemID)
	k, err := c.find(vaultID, itemID)
	if err != nil {
		return nil, err
	}
	return k.PublicKey, nil
}

func (c *Client) PrivateKey(_ context.Context, vaultID, itemID string) ([]byte, error) {
	c.calls = append(c.calls, "private "+vaultID+"/"+itemID)
	k, err := c.find(vaultID, itemID)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(k.PrivateKey), nil // a fresh buffer like op's, so callers may zero it
}

func (c *Client) AgeRecipient(_ context.Context, vaultID, itemID string) ([]byte, error) {
	c.calls = append(c.calls, "recipient "+vaultID+"/"+itemID)
	k, err := c.findAge(vaultID, itemID)
	if err != nil {
		return nil, err
	}
	return k.Recipient, nil
}

func (c *Client) AgeSecretKey(_ context.Context, vaultID, itemID string) ([]byte, error) {
	c.calls = append(c.calls, "secret "+vaultID+"/"+itemID)
	k, err := c.findAge(vaultID, itemID)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(k.Secret), nil // a fresh buffer like op's, so callers may zero it
}

// Calls returns the recorded calls in order.
func (c *Client) Calls() []string {
	return append([]string(nil), c.calls...)
}

// Count returns how many recorded calls start with prefix.
func (c *Client) Count(prefix string) int {
	n := 0
	for _, call := range c.calls {
		if strings.HasPrefix(call, prefix) {
			n++
		}
	}
	return n
}

func (c *Client) find(vaultID, itemID string) (Key, error) {
	if c.Err != nil {
		return Key{}, c.Err
	}
	for _, k := range c.Keys {
		if k.Item.VaultID == vaultID && k.Item.ID == itemID {
			return k, nil
		}
	}
	return Key{}, fmt.Errorf("%s/%s: %w", vaultID, itemID, onepassword.ErrNotFound)
}

func (c *Client) findAge(vaultID, itemID string) (AgeKey, error) {
	if c.Err != nil {
		return AgeKey{}, c.Err
	}
	for _, k := range c.AgeKeys {
		if k.Item.VaultID == vaultID && k.Item.ID == itemID {
			return k, nil
		}
	}
	return AgeKey{}, fmt.Errorf("%s/%s: %w", vaultID, itemID, onepassword.ErrNotFound)
}
