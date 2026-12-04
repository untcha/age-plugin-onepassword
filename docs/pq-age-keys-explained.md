# Post-quantum age keys, explained simply

## The problem

age encrypts your secrets, for example chezmoi files. Until now this plugin let you use an
**SSH key** stored in 1Password for that.

Since v1.4.0, age warns about SSH keys: a future quantum computer could break them. Anyone who
copies your encrypted files today could read them then.

age's fix is a new kind of key, the **post-quantum key** (`age1pq1…`). Normally its secret half
sits in a plain file on your disk, which is exactly what this plugin exists to avoid.

## What changed

The plugin now handles post-quantum keys the way it handles SSH keys: **the secret stays in
1Password and never touches your disk**.

- You keep the key in a 1Password **Password** item tagged `age/pq`. The secret goes in the
  password field; the public half (the "recipient") goes in a text field called `recipient`.
- `age-plugin-onepassword identity --key op://vault/item` writes a small identity file. It
  holds **no secret**, only an address (vault and item) and a fingerprint of the public key.
- When age decrypts, the plugin asks 1Password for the secret, uses it in memory and forgets it.
- The fingerprint lets the plugin check that the item in 1Password is still the same key. If
  the item was swapped, you get a clear error instead of a confusing failure.
- If a file was not encrypted with a post-quantum key, the plugin does not ask 1Password at all.

## Encrypting

Encryption only needs the public key, so neither the plugin nor 1Password is involved.

```mermaid
flowchart LR
    plain[secret.txt] --> age["age -r age1pq1…<br/>(public key, not secret)"]
    age --> enc[secret.age]
```

## Decrypting

```mermaid
flowchart TD
    start["age -d -i op.id secret.age"] --> plugin["age starts age-plugin-onepassword"]
    plugin --> pq{"File encrypted with a<br/>post-quantum key?"}
    pq -- no --> skip["Not mine: age tries the next identity<br/>(1Password is not asked)"]
    pq -- yes --> ask["Ask 1Password for the secret<br/>(you approve, e.g. Touch ID)"]
    ask --> found{"Item still there?"}
    found -- no --> warn["Warning: regenerate the identity<br/>age tries the next identity"]
    found -- yes --> match{"Fingerprint matches<br/>the identity file?"}
    match -- no --> err["Clear error: key does not match,<br/>regenerate the identity"]
    match -- yes --> unlock["Unlock the file in memory"]
    unlock --> out["Plaintext<br/>(secret forgotten, never on disk)"]
```

The same flow, showing who talks to whom:

```mermaid
sequenceDiagram
    participant You
    participant age
    participant Plugin as age-plugin-onepassword
    participant OP as 1Password
    You->>age: age -d -i op.id secret.age
    age->>Plugin: here are the file's stanzas
    Plugin->>Plugin: any post-quantum stanza? (if not: stop, no 1Password call)
    Plugin->>OP: read the password field of the pinned item
    OP->>You: approval prompt
    You-->>OP: approve
    OP-->>Plugin: secret key (kept in memory only)
    Plugin->>Plugin: check fingerprint, unwrap the file key
    Plugin-->>age: file key
    age-->>You: plaintext
```

## Before and after

| | SSH key (before) | Post-quantum key (new) |
|---|---|---|
| Secret stored in | 1Password | 1Password |
| On disk | identity file (no secret) | identity file (no secret) |
| Safe from future quantum computers | no | yes |
| age warning | yes | no |

One identity file can hold both kinds. While you migrate, old files still open with the SSH
key and new files open with the post-quantum key. A file only triggers a 1Password request for
the kind of key it was encrypted with.

## What testing against real 1Password found

- 1Password's tag search for `age/pq` also returns items tagged `age/pq/old`. The plugin now
  ignores those nested tags.
- 1Password's tag search ignores case. The plugin now does too, so an item tagged `AGE/PQ`
  works.

See the README section "Post-quantum age keys" for setup commands, and
`docs/superpowers/specs/2026-12-03-pq-age-keys-design.md` for the technical design.
