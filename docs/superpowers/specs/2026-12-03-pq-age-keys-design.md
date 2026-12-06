# Post-quantum age keys in 1Password — design

Date: 2026-12-03. Status: draft.

## Intent

age v1.4.0 warns about every non-post-quantum key, SSH keys included
(<https://age-encryption.org/pq-warning>), and later versions will block encrypting to them.
The fix is native hybrid age keys (`age1pq1…` / `AGE-SECRET-KEY-PQ-1…`, stanza type
`mlkem768x25519`). The goal is to keep the secret half of such a key in 1Password, the way
the plugin already does for SSH keys, so it is never stored on local disk.

## Goals

- Decrypt `mlkem768x25519` stanzas with a secret key read from 1Password.
- `recipients` lists the `age1pq1…` recipients stored in 1Password.
- `identity --key op://<vault>/<item>` writes a pinned identity for an age key item.
- Bump `filippo.io/age` (library and the `tool` directive) to v1.4.0.

## Non-goals

- Default (unpinned) identity for age keys. The stanza has no recipient tag, so a default
  identity would have to fetch and try every secret.
- Legacy X25519 (`AGE-SECRET-KEY-1…`) keys. The point of this work is moving off non-PQ keys.
- Key generation. Piping `age-keygen` output as a JSON item template into `op item create … -` already
  avoids disk; document it. Never pass the secret as an assignment argument (`password=…`): op warns that
  arguments are visible to other processes and land in shell history.
- A recipient-v1 plugin side. Encryption is plain `age -r age1pq1…`.
- Fallback search when a pinned age item is moved or recreated.

## Anti-goals

- Any secret on disk or in logs.
- 1Password calls for files that have no `mlkem768x25519` stanza.
- Breaking existing v1 (SSH) identities or the default SSH identity.

## 1Password item convention

- Category **Password**, tag **`age/pq`**.
- `password` field: `AGE-SECRET-KEY-PQ-1…`.
- Text field `recipient`: `age1pq1…` (not concealed, so listing reads no secret).

The tag is fixed, not configurable (my call: nobody asked for configurability; easy to add).

## Approaches considered

- **A. Payload v2 = vault ID + item ID + SHA-256(recipient)** — chosen. Short identity
  string (~180 chars). After fetching the secret, the plugin derives the recipient, hashes
  it and compares: a swapped item gives a clear error. No fallback: a moved item means
  regenerating the identity.
- B. A plus a fallback search over `age/pq` items. Matches SSH behaviour, but costs one op
  call per tagged item plus more code and tests. Rejected as not worth it.
- C. Vault + item only, no hash. Smallest, but a swapped item fails as a confusing
  "incorrect identity". Rejected.
- Embedding the full recipient (~1200 bytes) in the payload was dismissed: ~2000-char
  identity strings.

## Design

### Identity payload v2

`0x02`, then vault ID, item ID and the 32-byte SHA-256 of the recipient string, each with
the existing big-endian uint16 length prefix (`readField`). `DecodePayload` returns either
the v1 SSH pin or the v2 age pin; unknown versions stay an error. The hash input is the
canonical (lowercase) Bech32 recipient string, as returned by `String()` on a parsed recipient or
`HybridIdentity.Recipient()`. `identity --key` hashes the parsed field, never its raw text.

### Decrypt (`internal/identity`)

New pinned age identity:

1. No `mlkem768x25519` stanza → `age.ErrIncorrectIdentity`, zero 1Password calls.
2. Read the `password` field of the pinned item. No cache: each pinned identity reads its item once.
3. `age.ParseHybridIdentity`; hash `Recipient().String()` and compare with the pin.
   Mismatch → clear error naming the item.
4. `HybridIdentity.Unwrap(stanzas)`. A file encrypted to someone else's PQ key costs one
   op call and returns `age.ErrIncorrectIdentity`.
5. `ErrNotFound` → warn "regenerate the identity" in the log and return an error wrapping
   `age.ErrIncorrectIdentity` (no search). age only tries the next identity on that error, so a deleted
   item must not block a backup pin in the same file. Same outcome as the SSH pin after its fallback.

### 1Password boundary (`internal/onepassword`)

- `Client` gains listing of `age/pq` Password items (metadata only, via
  `op item list --categories Password --tags age/pq`), reading the `recipient` field, and
  reading the `password` field. Reuse `secretRef`, `ValidID`, timeouts and hints.
- Resolving `op://<vault>/<item>` must tell an SSH Key item from an `age/pq` item, so
  `identity --key` picks the right payload version. Anything else is an error.
- `fake` and `fakeop` get matching fixtures.

### CLI

- `recipients` lists the age recipients together with the SSH keys, sorted as today (vault,
  item, item ID); `--json` gains a `type`
  field (`ssh` / `age-pq`) so output stays unambiguous.
- `identity --key` accepts both item kinds.

### Docs

- README: item convention, `age-keygen` → JSON template → `op item create … -` example (secret on stdin
  only), migration note.
- `docs/manual-verification.md`: steps for a PQ key with the real `op`.

## Constraints

- Go stdlib + `filippo.io/age` only; no new dependency.
- Config stays env/file only (age passes no flags).
- Tests: table-driven unit tests with `fake`, an `fakeop`-backed `OpClient` test, and an
  e2e round trip (`age -r age1pq1…` → plugin decrypt) under the `integration` tag.

## Left to the builder

- Text output format of `recipients` for the long `age1pq1…` strings.
- Check whether age v1.4.0 prints the PQ warning when a plugin identity decrypts a PQ
  file. If it does, find out whether the plugin can avoid it and record the result.
