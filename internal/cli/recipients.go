package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"filippo.io/age"
	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"

	"github.com/untcha/age-plugin-onepassword/internal/onepassword"
)

type recipient struct {
	Type      string `json:"type"` // onepassword.ItemKind: "ssh" or "age-pq"
	Vault     string `json:"vault"`
	Item      string `json:"item"`
	VaultID   string `json:"vault_id"`
	ItemID    string `json:"item_id"`
	PublicKey string `json:"public_key"`
}

func newRecipientsCmd(a *app) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "recipients",
		Short: "List SSH public keys and age1pq recipients in 1Password, usable with age -r",
		Long: "Lists every SSH Key item's public key and every age/pq Password item's recipient.\n" +
			"Never reads private keys or secrets.\n\n" +
			"Each line starts with the item's op://<vault ID>/<item ID> reference, usable with\n" +
			"identity --key, followed by the vault and item names.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, logger, closeLog, err := a.setup(false)
			if err != nil {
				return err
			}
			defer closeLog()
			rs, skipped, err := listRecipients(cmd.Context(), a.opts.NewClient(cfg, logger), logger)
			if err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(a.opts.Stdout)
				enc.SetIndent("", "  ")
				if err := enc.Encode(rs); err != nil {
					return err
				}
			} else {
				// IDs in the reference: names can repeat or contain "/", so only IDs
				// always resolve with identity --key (#8).
				for _, r := range rs {
					fmt.Fprintf(
						a.opts.Stdout,
						"op://%s/%s (%s/%s): %s\n",
						r.VaultID,
						r.ItemID,
						safeName(r.Vault),
						safeName(r.Item),
						r.PublicKey,
					)
				}
			}
			// Print what worked, but fail so scripts notice the list is incomplete.
			if skipped > 0 {
				return fmt.Errorf("%d of %d items skipped, output is incomplete", skipped, skipped+len(rs))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

// listRecipients returns public keys sorted by vault, item title and item ID,
// and how many items were skipped because their public key could not be read.
func listRecipients(
	ctx context.Context, client onepassword.Client, logger *log.Logger,
) (rs []recipient, skipped int, err error) {
	items, err := client.ListSSHKeys(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("list SSH keys in 1Password: %w", err)
	}
	rs = make([]recipient, 0, len(items))
	for _, it := range items {
		// One read per item: op's bulk `item get -` measured no faster (#6).
		pub, err := client.PublicKey(ctx, it.VaultID, it.ID)
		if err != nil {
			if ctx.Err() != nil {
				return nil, 0, fmt.Errorf("list recipients: %w", ctx.Err())
			}
			logger.Warn("skipping item: cannot read public key", "item", it.Title, "vault", it.VaultName, "err", err)
			skipped++
			continue
		}
		rs = append(rs, recipient{
			Type:      string(onepassword.KindSSHKey),
			Vault:     it.VaultName,
			Item:      it.Title,
			VaultID:   it.VaultID,
			ItemID:    it.ID,
			PublicKey: string(bytes.TrimSpace(pub)),
		})
	}
	ages, ageSkipped, err := listAgeRecipients(ctx, client, logger)
	if err != nil {
		return nil, 0, err
	}
	rs = append(rs, ages...)
	skipped += ageSkipped
	slices.SortFunc(rs, func(x, y recipient) int {
		return cmp.Or(cmp.Compare(x.Vault, y.Vault), cmp.Compare(x.Item, y.Item), cmp.Compare(x.ItemID, y.ItemID))
	})
	return rs, skipped, nil
}

// listAgeRecipients returns the recipients of age/pq items and how many were
// skipped because the recipient could not be read or parsed.
func listAgeRecipients(
	ctx context.Context, client onepassword.Client, logger *log.Logger,
) (rs []recipient, skipped int, err error) {
	items, err := client.ListAgeKeys(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("list age keys in 1Password: %w", err)
	}
	for _, it := range items {
		raw, err := client.AgeRecipient(ctx, it.VaultID, it.ID)
		if err != nil {
			if ctx.Err() != nil {
				return nil, 0, fmt.Errorf("list recipients: %w", ctx.Err())
			}
			logger.Warn("skipping item: cannot read recipient", "item", it.Title, "vault", it.VaultName, "err", err)
			skipped++
			continue
		}
		rec, err := age.ParseHybridRecipient(string(raw))
		if err != nil {
			logger.Warn("skipping item: invalid age1pq recipient", "item", it.Title, "vault", it.VaultName, "err", err)
			skipped++
			continue
		}
		rs = append(rs, recipient{
			Type:      string(onepassword.KindAgePQ),
			Vault:     it.VaultName,
			Item:      it.Title,
			VaultID:   it.VaultID,
			ItemID:    it.ID,
			PublicKey: rec.String(),
		})
	}
	return rs, skipped, nil
}
