# age-plugin-onepassword

![age-plugin-onepassword](assets/readme-header-quantum-vault.webp)

An [age](https://age-encryption.org) plugin that decrypts files encrypted to SSH keys or
post-quantum age keys stored in 1Password. It reads **only the one secret key** a file was
encrypted to.

- Encryption is plain age with an SSH public key or `age1pq1…` recipient: no plugin, no
  1Password needed.
- Output files are standard age files.
- Ed25519 and RSA SSH keys (the types both 1Password and age support), and
  [post-quantum age keys](#post-quantum-age-keys) (`age1pq1…`).

> [!WARNING]
> **Use post-quantum age keys for new files, not SSH keys.** Files encrypted to an SSH key
> could be decrypted by a future quantum computer, and age v1.4.0+ warns about them. SSH key
> support stays so existing files keep decrypting. Create a
> [post-quantum key](#post-quantum-age-keys) and re-encrypt your files to it.

## Requirements

- [1Password CLI](https://developer.1password.com/docs/cli/) (`op`), signed in or with desktop app integration
- [age](https://github.com/FiloSottile/age) v1.1+ (plugin support); v1.3+ for post-quantum keys

## Install

Requires Go 1.27.5 and [Task](https://taskfile.dev).

```sh
git clone https://github.com/untcha/age-plugin-onepassword
cd age-plugin-onepassword
task install           # builds with the version from git describe, installs to ~/.local/bin
```

`~/.local/bin` must be on `PATH` so age can find the plugin.

## Usage

Create a post-quantum key in 1Password first, see [Post-quantum age keys](#post-quantum-age-keys).
Then list it, encrypt, pin and decrypt. Already using an SSH key? Follow the migration steps
at the end of that section instead of the `identity` line below.

```sh
age-plugin-onepassword recipients
# op://<vault ID>/<item ID> (Private/chezmoi-pq): age1pq1…

age -r "age1pq1…" -o secret.age secret.txt     # plain age, no plugin, no warning
age-plugin-onepassword identity --key "op://Private/chezmoi-pq" -o ~/.config/age/op.id
age -d -i ~/.config/age/op.id secret.age
```

The `op://` reference uses IDs, so it works with `identity --key` even when titles repeat or
names contain `/`. The vault and item names follow in parentheses. `--json` prints both as
separate fields, plus `type` (`age-pq` or `ssh`).

### Identity files

An identity file contains no key material, only references to 1Password items. `-o` never
overwrites an existing file. Several pins can share one file (e.g. laptop + backup):

```sh
age-plugin-onepassword identity --key "op://Private/laptop-pq" --key "op://Private/backup-pq" -o ~/.config/age/op.id
```

Pins can come from different vaults. Each pin stores its vault ID, so it is read from its own
vault, whatever the `vault` setting (see [Configuration](#configuration)) says:

```sh
age-plugin-onepassword identity --key "op://VaultA/laptop-pq" --key "op://VaultB/backup-pq" -o ~/.config/age/op.id
```

### SSH keys (existing files)

SSH keys still decrypt, so files encrypted before the switch keep working. Don't encrypt new
files to them (see the warning above). `recipients` lists SSH keys too (`ssh-ed25519 AAAAC3Nz…`).

```sh
# Decrypt without an identity file: finds the matching SSH key at decrypt time.
age -d -j onepassword secret.age

# Default identity file for SSH keys: same on every machine.
age-plugin-onepassword identity -o ~/.config/age/op.id

# Pinned SSH key; can share a file with post-quantum pins.
age-plugin-onepassword identity --key "op://Private/chezmoi-age" -o ~/.config/age/op.id
```

A pinned SSH identity survives the item being moved or recreated (it falls back to a
fingerprint search and logs a warning to regenerate it).

Pinned vs default identity:

| | Default (`-j onepassword` or `identity` without `--key`) | Pinned (`identity --key …`) |
|---|---|---|
| Key types | SSH only | SSH and post-quantum |
| 1Password calls per file | list SSH keys + read the matching private key | read 1 key per pin tried |
| `vault` setting | limits the search | ignored, except the SSH fallback search |
| Item moved or recreated | found again by the search | SSH: fingerprint search; post-quantum: fails, regenerate |
| Identity file | none, or the same file on every machine | one file per set of pinned items |

## Post-quantum age keys

Since v1.4.0, age warns about every non-post-quantum key, SSH keys included
(see [age-encryption.org/pq-warning](https://age-encryption.org/pq-warning)): a future quantum
computer could decrypt such files. The fix is a native post-quantum age key. The plugin keeps
its secret in 1Password, like an SSH key.

**Item convention:** a Password item tagged `age/pq`, with the secret
(`AGE-SECRET-KEY-PQ-1…`) in the `password` field and the recipient (`age1pq1…`) in a text field
named `recipient`.

Create one without the secret touching disk or a command line. `age-keygen -pq` (age v1.3+)
writes the key to a pipe, `jq` turns it into an item template held in a shell variable, and `op`
reads that from stdin (`-`). `printf` is a shell builtin, so the secret never shows up in the
process list. If no post-quantum key comes out, `jq` fails and `op` never runs. Never pass the
secret as an assignment argument such as `password=…`: arguments are visible to other processes
and land in shell history.

```sh
template=$(age-keygen -pq 2>/dev/null | jq -Rn '
  [inputs] as $l
  | (first($l[] | select(startswith("AGE-SECRET-KEY-PQ-1"))) // error("no AGE-SECRET-KEY-PQ-1 key")) as $sec
  | ($l[] | select(startswith("# public key: ")) | ltrimstr("# public key: ")) as $rec
  | {category: "PASSWORD",
     fields: [
       {id: "password", type: "CONCEALED", purpose: "PASSWORD", value: $sec},
       {id: "recipient", label: "recipient", type: "STRING", value: $rec}]}') &&
  printf '%s' "$template" | op item create --vault Private --title chezmoi-pq --tags age/pq - &&
  unset template
```

Then list, encrypt, pin and decrypt as shown in [Usage](#usage).

Post-quantum keys work with **pinned identities only**. Their stanzas carry no tag, so a
default identity would have to fetch every secret to find the right one. A pinned identity
fetches exactly its item, once per decrypt that includes a post-quantum stanza. It stores the
SHA-256 of the recipient and checks it against the fetched key. If the item is deleted or
moved, the plugin logs a warning and lets age try the other identities; regenerate the
identity file. SSH and post-quantum pins can share one identity file. Each post-quantum pin
reads its secret for every post-quantum file, even one encrypted only to another key, so
several post-quantum pins in one file mean several reads per decrypt.

To migrate from SSH keys, pin both keys in one new identity file, so files still encrypted to
the SSH key keep decrypting while you switch. `-o` never overwrites, so write a new file and
then replace the old one:

```sh
age-plugin-onepassword identity --key "op://Private/chezmoi-age" --key "op://Private/chezmoi-pq" \
  -o ~/.config/age/op-new.id
mv ~/.config/age/op-new.id ~/.config/age/op.id
```

Then re-encrypt each file to the new `age1pq1…` recipient. Once no file uses the SSH key, you
can drop its pin. Files an attacker may already have copied stay exposed to a future quantum
computer, re-encrypted or not.

## How it finds the key

For SSH keys, age writes a tag into each SSH stanza: the first 4 bytes of the SHA-256 of the public key.
1Password lists the full SHA-256 fingerprint of every SSH key as metadata. The plugin
compares the two, then reads only the matching private key. Files without SSH stanzas
cause no SSH key reads.

## Configuration

age starts the plugin without user flags, so settings come from env vars or
`$XDG_CONFIG_HOME/age-plugin-onepassword/config.yaml` (env wins).

| Key | Env | Default | Purpose |
|---|---|---|---|
| `vault` | `AGE_PLUGIN_ONEPASSWORD_VAULT` | all vaults | only search this vault; pinned identities skip it, except the SSH fallback search |
| `account` | `AGE_PLUGIN_ONEPASSWORD_ACCOUNT` | op default | `op --account` |
| `op` | `AGE_PLUGIN_ONEPASSWORD_OP` | `op` | path to the op binary |
| `timeout` | `AGE_PLUGIN_ONEPASSWORD_TIMEOUT` | `2m` | per op call |
| `log_file` | `AGE_PLUGIN_ONEPASSWORD_LOG_FILE` | none | debug log destination |
| `log_level` | `AGE_PLUGIN_ONEPASSWORD_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |

```yaml
vault: Private
log_file: ~/.local/state/age-plugin-onepassword.log
log_level: debug
```

Paths (`op`, `log_file`) must be absolute or start with `~/`; `op` may also be a bare command
name found via `PATH`. Other relative paths are rejected, because age runs plugins with the
temp directory as working directory. Missing parent directories of `log_file` are created
(mode `0700`).

## Debugging

```sh
AGEDEBUG=plugin age -d -i ~/.config/age/op.id secret.age
```

age then shows the plugin's debug logs on stderr. Note: age itself also prints the whole plugin
protocol exchange, **including the decrypted file key** — use it only with test files.
Alternatively set `log_file` (and `log_level: debug`) to log to a file.

## chezmoi

```toml
encryption = "age"
[age]
  command    = "age"
  identity   = "~/.config/chezmoi/op.id"
  recipient  = "age1pq1…"
```

Create the identity with `age-plugin-onepassword identity --key op://<vault>/<item> -o ~/.config/chezmoi/op.id`
for the [post-quantum item](#post-quantum-age-keys).

## Security notes

- SSH private keys are read only after a tag match, kept in memory for one process, never
  logged or written to disk. Post-quantum secrets are read only for files with a
  post-quantum stanza, never logged or written to disk. Both are overwritten with zeros
  once decryption is done; Go cannot guarantee that no other copy stays in memory.
- Identity files hold no secrets; pinned identities hold vault ID, item ID and the public key
  (SSH) or the SHA-256 of the recipient (post-quantum).
- The stanza tag reveals which SSH key a file is for to anyone who has that public key
  (standard age behaviour).
- The plugin trusts the `op` binary, its environment and its config file. Set `op` to an
  absolute path; see the [trust boundary](SECURITY.md#trust-boundary).

## Development

```sh
task check             # fmt, lint, tests
task test:integration  # round trip through the real age CLI with a fake op
task vuln              # govulncheck (pinned)
task build
```

Verification against the real 1Password CLI is a manual checklist:
[docs/manual-verification.md](docs/manual-verification.md).

## License

MIT, see [LICENSE](LICENSE).
