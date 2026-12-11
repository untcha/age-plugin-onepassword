package onepassword

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/charmbracelet/log"
)

var _ Client = (*OpClient)(nil)

// OpOptions configures OpClient.
type OpOptions struct {
	Bin     string        // op binary; "op" resolves via PATH
	Vault   string        // optional: limit ListSSHKeys and ListAgeKeys to this vault
	Account string        // optional: --account for every call
	Timeout time.Duration // per call; 0 means none
	Logger  *log.Logger
}

// OpClient implements Client with the 1Password CLI.
type OpClient struct {
	opts OpOptions
}

// NewOpClient returns a Client that shells out to op.
func NewOpClient(opts OpOptions) *OpClient {
	if opts.Bin == "" {
		opts.Bin = "op"
	}
	if opts.Logger == nil {
		opts.Logger = log.New(io.Discard)
	}
	return &OpClient{opts: opts}
}

func (c *OpClient) ListSSHKeys(ctx context.Context) ([]Item, error) {
	raw, err := c.list(ctx, "--categories", "SSH Key")
	if err != nil {
		return nil, err
	}
	items := make([]Item, 0, len(raw))
	for _, r := range raw {
		it := r.item(KindSSHKey)
		it.Fingerprint = r.AdditionalInformation
		items = append(items, it)
	}
	return items, nil
}

func (c *OpClient) ListAgeKeys(ctx context.Context) ([]Item, error) {
	raw, err := c.list(ctx, "--categories", "Password", "--tags", AgeKeyTag)
	if err != nil {
		return nil, err
	}
	items := make([]Item, 0, len(raw))
	for _, r := range raw {
		// op --tags also matches nested tags (age/pq/old); keep age/pq itself, as ResolveItem does.
		if !hasAgeTag(r.Tags) {
			continue
		}
		items = append(items, r.item(KindAgePQ))
	}
	return items, nil
}

func (c *OpClient) ResolveItem(ctx context.Context, vault, item string) (Item, error) {
	// "--" keeps titles like "-backup" from being parsed as flags (verified against op 2.42.0).
	out, err := c.run(ctx, "item get", "item", "get", "--vault", vault, "--format", "json", "--", item)
	if err != nil {
		return Item{}, err
	}
	var r opItem
	if err := json.Unmarshal(out, &r); err != nil {
		return Item{}, fmt.Errorf("decode op item get: %w", err)
	}
	var kind ItemKind
	switch {
	case r.Category == "SSH_KEY":
		kind = KindSSHKey
	case r.Category == "PASSWORD" && hasAgeTag(r.Tags):
		kind = KindAgePQ
	default:
		return Item{}, fmt.Errorf("1Password item %q (%s) is not an SSH Key or %s Password item",
			r.Title, r.Category, AgeKeyTag)
	}
	if !ValidID(r.ID) || !ValidID(r.Vault.ID) {
		return Item{}, fmt.Errorf("1Password item %q: invalid ID", r.Title)
	}
	return r.item(kind), nil
}

func (c *OpClient) PublicKey(ctx context.Context, vaultID, itemID string) ([]byte, error) {
	return c.readField(ctx, vaultID, itemID, "public key")
}

func (c *OpClient) PrivateKey(ctx context.Context, vaultID, itemID string) ([]byte, error) {
	ref, err := secretRef(vaultID, itemID, "private key?ssh-format=openssh")
	if err != nil {
		return nil, err
	}
	return c.run(ctx, "read", "read", ref)
}

func (c *OpClient) AgeRecipient(ctx context.Context, vaultID, itemID string) ([]byte, error) {
	return c.readField(ctx, vaultID, itemID, "recipient")
}

func (c *OpClient) AgeSecretKey(ctx context.Context, vaultID, itemID string) ([]byte, error) {
	return c.readField(ctx, vaultID, itemID, "password")
}

// hasAgeTag reports whether tags hold AgeKeyTag. Case is ignored like op does (verified against op 2.43.0).
func hasAgeTag(tags []string) bool {
	return slices.ContainsFunc(tags, func(t string) bool { return strings.EqualFold(t, AgeKeyTag) })
}

// list runs "op item list" with filter args and drops items with invalid IDs.
func (c *OpClient) list(ctx context.Context, filter ...string) ([]opItem, error) {
	args := append([]string{"item", "list"}, filter...)
	args = append(args, "--format", "json")
	if c.opts.Vault != "" {
		args = append(args, "--vault", c.opts.Vault)
	}
	out, err := c.run(ctx, "item list", args...)
	if err != nil {
		return nil, err
	}
	var raw []opItem
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, fmt.Errorf("decode op item list: %w", err)
	}
	valid := raw[:0]
	for _, r := range raw {
		if !ValidID(r.ID) || !ValidID(r.Vault.ID) {
			c.opts.Logger.Warn("skipping 1Password item with invalid ID", "item", r.Title)
			continue
		}
		valid = append(valid, r)
	}
	return valid, nil
}

// readField reads one field of an item, trimmed. Output is never logged.
func (c *OpClient) readField(ctx context.Context, vaultID, itemID, field string) ([]byte, error) {
	ref, err := secretRef(vaultID, itemID, field)
	if err != nil {
		return nil, err
	}
	out, err := c.run(ctx, "read", "read", ref)
	if err != nil {
		return nil, err
	}
	return bytes.TrimSpace(out), nil
}

// run executes op and returns stdout. stdin and stderr are never inherited:
// in plugin mode they carry the age protocol. stdout is never logged.
func (c *OpClient) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if c.opts.Account != "" {
		// A global flag before the subcommand, so it never lands after "--".
		args = append([]string{"--account", c.opts.Account}, args...)
	}
	if c.opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.opts.Timeout)
		defer cancel()
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, c.opts.Bin, args...) //nolint:gosec // G204: op path is config; args built here.
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	start := time.Now()
	err := cmd.Run()
	c.opts.Logger.Debug("op call", "cmd", name, "duration", time.Since(start), "ok", err == nil)
	if err == nil {
		return stdout.Bytes(), nil
	}
	msg := strings.TrimSpace(stderr.String())
	shown := capStderr(msg) // match on msg, show only shown
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded) && c.opts.Timeout > 0:
		return nil, fmt.Errorf("op %s: %w (hint: no answer within %s; approve any open 1Password "+
			"prompt or raise the timeout setting)", name, ctx.Err(), c.opts.Timeout)
	case ctx.Err() != nil:
		return nil, fmt.Errorf("op %s: %w", name, ctx.Err())
	case isNotFound(msg):
		return nil, fmt.Errorf("op %s: %w: %s", name, ErrNotFound, shown)
	case hintFor(msg) != "":
		return nil, fmt.Errorf("op %s: %w: %s (hint: %s)", name, err, shown, hintFor(msg))
	default:
		return nil, fmt.Errorf("op %s: %w: %s", name, err, shown)
	}
}

// maxStderr caps how much of op's stderr goes into an error. Errors reach the
// terminal, age and the log file; op's messages are far shorter than this.
const maxStderr = 512

// capStderr shortens s to at most maxStderr bytes, cutting at a rune
// boundary and marking the cut with "…".
func capStderr(s string) string {
	if len(s) <= maxStderr {
		return s
	}
	cut := maxStderr
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func secretRef(vaultID, itemID, field string) (string, error) {
	if !ValidID(vaultID) || !ValidID(itemID) {
		return "", fmt.Errorf("invalid 1Password IDs %q/%q", vaultID, itemID)
	}
	return "op://" + vaultID + "/" + itemID + "/" + field, nil
}

// isNotFound matches op's messages for missing items and vaults, verified
// against op 2.39.0 (docs/manual-verification.md). Keep fakeop messages in sync.
func isNotFound(stderr string) bool {
	return strings.Contains(stderr, "isn't an item") || strings.Contains(stderr, "isn't a vault")
}

// opItem is the subset of op's item JSON the plugin uses.
type opItem struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Category string `json:"category"`
	Vault    struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"vault"`
	AdditionalInformation string   `json:"additional_information"`
	Tags                  []string `json:"tags"`
}

func (r opItem) item(kind ItemKind) Item {
	return Item{Kind: kind, ID: r.ID, Title: r.Title, VaultID: r.Vault.ID, VaultName: r.Vault.Name}
}
