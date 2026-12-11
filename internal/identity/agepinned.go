package identity

import (
	"errors"
	"fmt"

	"filippo.io/age"

	"github.com/untcha/age-plugin-onepassword/internal/onepassword"
)

// pqStanzaType is the stanza type of age1pq (ML-KEM-768 + X25519) recipients.
const pqStanzaType = "mlkem768x25519"

// agePinnedIdentity reads the secret of one age/pq item. The stanza carries
// no recipient tag, so any file with a PQ stanza costs one 1Password call.
type agePinnedIdentity struct {
	d   *Decoder
	pin AgePin
}

func (i *agePinnedIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	if !hasPQStanza(stanzas) {
		return nil, age.ErrIncorrectIdentity
	}
	item := i.pin.VaultID + "/" + i.pin.ItemID
	secret, err := i.d.client.AgeSecretKey(i.d.ctx, i.pin.VaultID, i.pin.ItemID)
	defer clear(secret) // best effort, see Decoder.Close
	switch {
	case errors.Is(err, onepassword.ErrNotFound):
		i.d.logger.Warn("pinned 1Password age key not found; regenerate the identity",
			"vault", i.pin.VaultID, "item", i.pin.ItemID)
		return nil, fmt.Errorf("pinned 1Password item %s not found: %w", item, age.ErrIncorrectIdentity)
	case err != nil:
		return nil, fmt.Errorf("read pinned age key %s: %w", item, err)
	}
	// age's parse error is dropped on purpose: it could quote parts of the secret.
	id, err := age.ParseHybridIdentity(string(secret))
	if err != nil {
		return nil, fmt.Errorf("1Password item %s: password field is not an AGE-SECRET-KEY-PQ-1 key", item)
	}
	if RecipientHash(id.Recipient().String()) != i.pin.RecipientHash {
		return nil, fmt.Errorf("1Password item %s: key does not match pinned recipient; regenerate the identity", item)
	}
	fileKey, err := id.Unwrap(stanzas)
	if err != nil {
		return nil, fmt.Errorf("pinned age identity %s: %w", item, err)
	}
	return fileKey, nil
}

func hasPQStanza(stanzas []*age.Stanza) bool {
	for _, s := range stanzas {
		if s.Type == pqStanzaType {
			return true
		}
	}
	return false
}
