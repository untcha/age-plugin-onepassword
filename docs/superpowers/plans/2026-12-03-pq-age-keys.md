# Post-quantum age keys Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Decrypt `mlkem768x25519` (age1pq) files with a secret key kept in a 1Password item tagged `age/pq`, via a pinned identity.

**Architecture:** `onepassword` gains age-key listing, item resolution that tells SSH keys from `age/pq` items, and field reads. `identity` gains payload v2 (vault ID, item ID, SHA-256 of the recipient) and a pinned age identity that unwraps with `age.ParseHybridIdentity`. The CLI `identity --key` and `recipients` handle both kinds. Encryption stays plain `age -r age1pq1…`.

**Tech Stack:** Go, `filippo.io/age` v1.4.0 (library and `tool` directive), cobra, charmbracelet/log. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-03-pq-age-keys-design.md`

## Global Constraints

- Branch `feat/pq-age-keys` (exists).
- **Never run `git add/commit/push`.** Each task ends by proposing a commit message per `docs/COMMIT_GUIDE.md`; the user commits.
- Item convention: category Password (op JSON `"PASSWORD"`), tag `age/pq` (fixed, not configurable), secret in field `password`, recipient in text field `recipient`.
- Stanza type `mlkem768x25519`. Payload v2 version byte `0x02`.
- Pinned only: no default identity for age keys, no fallback search on `ErrNotFound`.
- Secrets (`AGE-SECRET-KEY-PQ-1…`) never appear in logs or error messages; `op read` output is never logged.
- Files without a `mlkem768x25519` stanza cause zero 1Password calls from an age identity.
- Existing v1 (SSH) payloads and the default identity keep working unchanged.
- Unit test names must not start with `TestI`; integration tests are `TestIntegration*` behind `//go:build integration`.
- `task check` must pass at the end of every task (`task lint:fmt` first if golines/gofmt complain). Justify every `//nolint` inline.

## Review Focus

1. **File encrypted to someone else's PQ key:** age identity returns an error wrapping `age.ErrIncorrectIdentity` (age then tries other identities), after exactly one secret read. Pinned in Task 4.
2. **Secret with trailing newline** (op read output): parses fine. `OpClient` trims; pinned in Task 2.
3. **`password` field holds garbage or a legacy `AGE-SECRET-KEY-1…`:** clear error naming the item, and the error text does not contain the secret. Pinned in Task 4.
4. **`identity --key` on a Password item without the `age/pq` tag, or an `age/pq` tag on a non-Password item:** error "is not an SSH Key or age/pq Password item". Pinned in Task 2 (`ResolveItem`) and Task 5.
5. **Mixed identity file** (SSH pin + age pin): an SSH file makes no age secret read, a PQ file makes no SSH private key read. Pinned in Task 4 and Task 6.

---

### Task 1: Bump age to v1.4.0

**Files:**

- Modify: `go.mod`, `go.sum`; any file `task lint` flags.
- [ ] **Step 1:** `go get filippo.io/age@v1.4.0 && go mod tidy`. Check `go.mod` shows `filippo.io/age v1.4.0` and the `tool filippo.io/age/cmd/age` line remains.
- [ ] **Step 2:** `task check`. v1.4.0 deprecates `agessh.NewEd25519Recipient`, `agessh.NewRSARecipient` and `age.GenerateX25519Identity`, and `.golangci.yml` lints tests, so staticcheck SA1019 fires at five test-fixture lines: `internal/testutil/keys.go:100`, `:102`, `internal/identity/default_test.go:57`, `:127`, `internal/identity/tag_test.go:60`. Add `//nolint:staticcheck // SA1019: test fixture for legacy SSH/X25519 recipients.` to each. Plugin code (`agessh.ParseIdentity` in `decoder.go`) is not deprecated and needs nothing; if lint flags any other line, justify it the same way. Expected: PASS.
- [ ] **Step 3:** `task test:integration`. Expected: PASS (the e2e builds age v1.4.0 via the tool directive).
- [ ] **Step 4:** Propose commit: `build 🏗️(deps): bump filippo.io/age to v1.4.0`.

### Task 2: 1Password boundary for age/pq items

**Files:**

- Modify: `internal/onepassword/client.go`, `internal/onepassword/op.go`, `internal/onepassword/fake/fake.go`, `internal/onepassword/fakeop/main.go`, `internal/testutil/fakeop.go`, `internal/testutil/keys.go`, `internal/cli/identity.go` (call-site rename only), `internal/cli/cli_test.go`
- Test: `internal/onepassword/op_test.go`, `internal/onepassword/client_test.go`

**Interfaces:**

- Produces (in `onepassword`):

  ```go
  const AgeKeyTag = "age/pq"
  type ItemKind string
  const (
      KindSSHKey ItemKind = "ssh"
      KindAgePQ  ItemKind = "age-pq"
  )
  // Item is the metadata of a resolved item. No secrets.
  type Item struct {
      Kind                              ItemKind
      ID, Title, VaultID, VaultName     string
  }
  // Client additions; ResolveSSHKey is removed.
  ListAgeKeys(ctx context.Context) ([]Item, error)                 // Kind = KindAgePQ
  ResolveItem(ctx context.Context, vault, item string) (Item, error)
  AgeRecipient(ctx context.Context, vaultID, itemID string) ([]byte, error) // field "recipient", trimmed
  AgeSecretKey(ctx context.Context, vaultID, itemID string) ([]byte, error) // field "password", trimmed
  ```

- Produces (in `fake`): `type AgeKey struct { Item onepassword.Item; Recipient, Secret []byte }`; `Client.AgeKeys []AgeKey`. Recorded calls: `"list-age"`, `"resolve v/i"`, `"recipient v/i"`, `"secret v/i"`. `ResolveItem` searches `Keys` (Kind SSH) then `AgeKeys`.

- Produces (in `testutil`): `AgePQ(t testing.TB) *age.HybridIdentity` (wraps `age.GenerateHybridIdentity`); `OpItem.Age *age.HybridIdentity` — when set, `WriteFakeOpDir` writes category `"PASSWORD"`, `"tags": ["age/pq"]`, and files `password` (`Age.String()`) and `recipient` (`Age.Recipient().String()`) instead of SSH key files.

- [ ] **Step 1: Write failing `OpClient` tests** in `op_test.go` (table-driven, using `testutil.WriteFakeOpDir` + `FAKEOP_LOG` like existing tests):
  - `TestListAgeKeys`: fixture with one SSH item and one age item → returns one `Item{Kind: KindAgePQ, ...}`; logged call is `item list --categories Password --tags age/pq --format json`; with `Vault` option set, `--vault <v>` is appended.
  - `TestResolveItem`: SSH item → `KindSSHKey`; age item → `KindAgePQ`; Password item without tag → error containing `is not an SSH Key or age/pq Password item`; missing → `errors.Is(err, ErrNotFound)`.
  - `TestAgeFields`: `AgeRecipient` returns `Age.Recipient().String()` and logs `read op://v1/pq/recipient`; `AgeSecretKey` returns `Age.String()` with no trailing newline and logs `read op://v1/pq/password`; invalid IDs fail without calling op.

- [ ] **Step 2:** `go test ./internal/onepassword/...` → FAIL (undefined methods).

- [ ] **Step 3: Implement.**
  - `opItem` gains `Tags []string \`json:"tags"\``. `ResolveItem` uses the existing `item get` call: `SSH_KEY` → `KindSSHKey`; `PASSWORD` with `AgeKeyTag` in `Tags` → `KindAgePQ`; else the error above with the title and category.
  - `ListAgeKeys` mirrors `ListSSHKeys` (same invalid-ID skip, same `--vault`).
  - `AgeRecipient`/`AgeSecretKey` via `secretRef` + `run("read", …)` + `bytes.TrimSpace`.
  - Delete `ResolveSSHKey` from interface, `OpClient`, `fake`; update `cli/identity.go` to call `ResolveItem` and error on `KindAgePQ` for now (`"age keys not supported yet"`; Task 5 replaces it).
  - `fakeop`: add `Tags []string \`json:"tags,omitempty"\`` to its `item` struct (otherwise `item get` re-encodes without tags and `ResolveItem` never sees `age/pq`); `item list` accepts either `--categories "SSH Key"` or `--categories Password --tags age/pq` and filters `items.json` by category (`SSH_KEY`/`PASSWORD`) and tag; `read` maps fields `password` and `recipient` to same-named files. Update the package doc comment.

- [ ] **Step 4:** `task check` → PASS.

- [ ] **Step 5:** Propose commit: `feat ✨(onepassword): list, resolve and read age/pq items`.

### Task 3: Identity payload v2

**Files:**

- Modify: `internal/identity/encoding.go`, `internal/identity/decoder.go` (call site), `internal/cli/cli_test.go` (call site)
- Test: `internal/identity/encoding_test.go`

**Interfaces:**

- Produces (in `identity`):

  ```go
  // AgePin identifies one age/pq Password item. It holds no secrets.
  type AgePin struct {
      VaultID, ItemID string
      RecipientHash   [32]byte // sha256 of the age1pq1… string
  }
  // Payload is a decoded identity payload; both nil = default identity.
  type Payload struct {
      SSH *Pin
      Age *AgePin
  }
  func RecipientHash(recipient string) [32]byte
  func EncodeAgePinned(p AgePin) (string, error)
  func DecodePayload(data []byte) (Payload, error) // signature change
  ```

- [ ] **Step 1: Write failing tests** in `encoding_test.go`:
  - `TestAgePinnedRoundTrip`: `EncodeAgePinned` → `ageplugin.ParseIdentity` → `DecodePayload` gives `Payload{Age: &p}`, `SSH == nil`; the identity string starts with `AGE-PLUGIN-ONEPASSWORD-1` and is under 200 characters.
  - Extend the malformed-payload table: v2 with a 31-byte hash field, v2 with trailing bytes, v2 with invalid vault ID `"a/b"`, version `0x03` → all error.
  - `EncodeAgePinned` with invalid IDs → error.
  - Existing v1 and default cases updated to the `Payload` return.

- [ ] **Step 2:** `go test ./internal/identity -run 'Pin|Payload'` → FAIL.

- [ ] **Step 3: Implement.** v2 layout: `0x02`, then vault ID, item ID, hash, each with the existing uint16 length prefix and `readField`; the hash field must be exactly 32 bytes. Reuse ID validation via `onepassword.ValidID`. Update the two `DecodePayload` callers (decoder dispatch: `SSH` → `pinnedIdentity`, `Age` → Task 4; until then return an error `"age identities not supported yet"`).

- [ ] **Step 4:** `task check` → PASS.

- [ ] **Step 5:** Propose commit: `feat ✨(identity): add payload v2 for pinned age keys`.

### Task 4: Pinned age identity

**Files:**

- Create: `internal/identity/agepinned.go`
- Modify: `internal/identity/decoder.go`
- Test: `internal/identity/agepinned_test.go`

**Interfaces:**

- Consumes: `Client.AgeSecretKey`, `AgePin`, `RecipientHash` (Tasks 2–3), `fake.AgeKey`, `testutil.AgePQ`, `testutil.Wrap`, `testutil.FileKey`.
- Produces: `Decoder.Decode` returns `*agePinnedIdentity` for v2 payloads.
- [ ] **Step 1: Write failing table-driven tests** in `agepinned_test.go` (fake client, `testutil.Wrap` with `id.Recipient()`):
  - matching PQ stanza → returns file key; calls == `["secret v1/pq"]`.
  - only SSH / X25519 stanzas → `errors.Is(err, age.ErrIncorrectIdentity)`, calls empty.
  - PQ stanza for another hybrid key → `errors.Is(err, age.ErrIncorrectIdentity)`, exactly one `secret` call.
  - item's secret is a different key than the pinned hash → error contains `does not match pinned recipient`, not `ErrIncorrectIdentity`.
  - secret is `"garbage"` and a fixed legacy key literal `AGE-SECRET-KEY-1…` hard-coded in the test (not `age.GenerateX25519Identity`, deprecated in v1.4.0 and flagged by lint) → error names the item; `strings.Contains(err.Error(), secret)` is false.
  - item missing (`ErrNotFound`) → `errors.Is(err, age.ErrIncorrectIdentity)` (so age tries the next identity), a warning containing `regenerate the identity` is logged; calls == one `secret`.
- [ ] **Step 2:** `go test ./internal/identity -run Age` → FAIL.
- [ ] **Step 3: Implement** `agePinnedIdentity.Unwrap(stanzas []*age.Stanza) ([]byte, error)` per spec "Decrypt" steps 1–5. Call `d.client.AgeSecretKey` directly, no cache: age calls `Unwrap` once per identity per file and `identity --key` rejects duplicate items, so a cache would never hit and only keep the secret in memory longer. Wrap parse errors without `%v` of the secret (age's parse errors do not echo input, but the test pins it).
- [ ] **Step 4:** `task check` → PASS.
- [ ] **Step 5:** Propose commit: `feat ✨(identity): decrypt age1pq files with pinned 1Password keys`.

### Task 5: CLI `identity --key` and `recipients`

**Files:**

- Modify: `internal/cli/identity.go`, `internal/cli/recipients.go`
- Test: `internal/cli/cli_test.go`

**Interfaces:**

- Consumes: `ResolveItem`, `ListAgeKeys`, `AgeRecipient`, `EncodeAgePinned`, `RecipientHash`, `ItemKind` values.
- Produces: `recipient` JSON gains `Type string \`json:"type"\`` with values `"ssh"` / `"age-pq"`.
- [ ] **Step 1: Write failing tests** in `cli_test.go`:
  - `identity --key op://Private/pq` → block `# Item: Private/pq`, `# Recipient: age1pq1…`, identity decodes to `Payload{Age}` with hash of the fake recipient; calls == `resolve`, `recipient` (no `secret`).
  - mixed `--key op://Private/ssh --key op://Private/pq` → two blocks, one v1 and one v2.
  - `recipient` field that `age.ParseHybridRecipient` rejects → error naming the ref, nothing written.
  - `recipient` field stored all-uppercase → identity's hash equals `RecipientHash` of the lowercase recipient.
  - `recipients` lists SSH and age items sorted as today; `--json` has `"type": "ssh"` and `"type": "age-pq"`; an age item whose recipient read fails is skipped and the command errors with `1 of N items skipped`.
  - Existing tests adjusted for the new `type` field and the "items skipped" wording.
- [ ] **Step 2:** `go test ./internal/cli` → FAIL.
- [ ] **Step 3: Implement.** `pinnedBlock` switches on `it.Kind`; age branch reads `AgeRecipient`, parses it with `age.ParseHybridRecipient`, encodes `AgePin{VaultID, ItemID, RecipientHash(parsed.String())}`. Hash the canonical (lowercase) form, never the raw field: bech32 accepts all-uppercase input, so a raw `AGE1PQ1…` would never match the decrypt-side hash. `listRecipients` appends `ListAgeKeys` + `AgeRecipient` results (validated the same way; invalid counts as skipped). Update `Short`/`Long`/flag help: "SSH Key or age/pq item"; recipients "SSH public keys and age1pq recipients".
- [ ] **Step 4:** `task check` → PASS.
- [ ] **Step 5:** Propose commit: `feat ✨(cli): support age/pq items in identity and recipients`.

### Task 6: End-to-end round trip and docs

**Files:**

- Modify: `e2e/roundtrip_test.go`, `README.md`, `docs/manual-verification.md`
- [ ] **Step 1: Add e2e subtests** to `TestIntegrationRoundTrip` (fixture gains `OpItem{Age: testutil.AgePQ(t), VaultID: "v1", VaultName: "Private", ItemID: "pq", Title: "pq"}`):
  - `pq pinned identity`: `age -r <recipient>` encrypt; stderr must not contain `quantum`. `identity --key op://Private/pq -o id`; decrypt with `age -d -i id` → plaintext; op calls == `["read op://v1/pq/password"]`. Capture decrypt stderr and `t.Logf` it (records whether age v1.4.0 warns on plugin decrypt; spec "left to the builder").
  - `pq identity skips SSH files`: decrypt the existing SSH ciphertext with a file holding both an SSH pin and the PQ pin → plaintext; no `read …/password` call.
  - Update existing call-log expectations if Task 2 changed them (it should not for SSH).
- [ ] **Step 2:** `task test:integration` → PASS. If decrypt stderr shows the PQ warning, report it to the user with the output; do not silence it in code.
- [ ] **Step 3: Docs.** README: new "Post-quantum age keys" section (item convention; create by piping a Password item JSON template (built from `age-keygen` output, e.g. with `jq`) into
  `op item create --vault <v> --tags age/pq -`. The secret must never be an assignment argument (`password=…`):
  op warns that arguments are visible to other processes and land in shell history. Note the key touches neither
  disk nor argv; test the snippet against real `op` during manual verification; encrypt with `age -r age1pq1…`; pin with `identity --key`; pinned only and why; migration from SSH: re-encrypt). Mention the PQ warning and link <https://age-encryption.org/pq-warning>. `manual-verification.md`: checklist items for create item, `recipients`, `identity --key`, decrypt with one Touch ID prompt, tag filtering with real `op` (`--tags age/pq` nested-tag behaviour). Run `task md:lint`.
- [ ] **Step 4:** `task check && task test:integration && task vuln` → PASS.
- [ ] **Step 5:** Propose commit: `test 🧪(e2e): round trip with pinned age1pq key` and `docs 📚(readme): document post-quantum age keys` (or one combined commit, user's choice).
