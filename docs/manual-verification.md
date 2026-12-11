# Manual verification against real 1Password

Automated tests use a fake `op`. This checklist verifies the plugin against the real 1Password
CLI. Re-run it after significant `op` upgrades or changes to `internal/onepassword`.

## Last run

2026-12-11, `op` 2.43.0, macOS, branch `fix/sanitize-item-names` — control characters in titles
(issue #21) and `op` error output (issue #23, step 12): a throwaway Password item, then step 11;
all passed:

| Check | Result |
|---|---|
| `op item create --dry-run` with a newline and `\x1b[31m` in the title | accepted, title unchanged |
| `op item create` with that title, then `op item get` and `op item list` | stored and returned unchanged (`\n`, `\u001b` in JSON) |
| Step 11 `identity` | one `# Item: Private/age-test-ctrl?AGE-PLUGIN-ONEPASSWORD-1FAKE?[31m` line, one identity line |
| Step 11 `recipients` | the item on one line, `?` in place of control characters, no ESC byte |
| Step 12 `op read` failures on an existing item | `grep -c CANARY` = 0; stderr names the reference, IDs and labels only |
| Step 12 missing item, missing vault, `item get` missing item | same; no field value in stderr |

## Earlier run, 2026-12-03

2026-12-03, `op` 2.43.0, age v1.4.0, macOS, branch `feat/pq-age-keys` — step 10 partial (README key
snippet, no `ps` check); all passed after the nested-tag fix:

| Check | Result |
|---|---|
| Decrypt a PQ file with a pinned age identity | plaintext matches; one `read`, no `item list`; no PQ warning |
| SSH-only file with the same identity file | "no identity matched", no 1Password call |
| `op item get` on the PQ item | `"category": "PASSWORD"`, `"tags": ["age/pq"]` |
| `op item list --tags age/pq` | **also returns items tagged `age/pq/old`**; `ListAgeKeys` now keeps only `age/pq` itself |
| Item tagged `AGE/PQ` | stored as typed; `--tags age/pq` returns it, so the plugin now ignores tag case too |

## Earlier run, 2026-11-25

2026-11-25, `op` 2.42.0, macOS, plugin v0.5.1 — steps 3–5 and 8 with an item titled `-backup`;
all passed:

| Check | Result |
|---|---|
| `recipients` text output | `op://<vault ID>/<item ID> (TEMP/-backup): ssh-ed25519 …`, exit 0 |
| `recipients` op calls | one `item list` + one `read` per key |
| `identity --key` with the printed ID reference | pins the item (`# Item: TEMP/-backup`) |
| `identity --key "op://TEMP/-backup"` | pins the item (#9) |
| Decrypt with both pinned identities and `-j onepassword` | all decrypt |
| `recipients` and `-j onepassword` with the account option set | both work (`--account` before the subcommand) |

## Earlier run, also 2026-11-25

2026-11-25, `op` 2.42.0, macOS — partial run for the bulk public-key fetch (issue #6, step 1)
and titles starting with `-` (issue #9, step 8); all confirmed. The bulk fetch was reverted in
v0.5.1 because it measured no faster; its rows stay here so it is not retried blindly:

| Check | Result |
|---|---|
| `op item get -` with item list JSON on stdin | one JSON object per item, a stream, never an array |
| Objects with `--fields 'label=public key'` | `id`, `type`, `label`, `value`, `reference` only; no item or vault ID |
| `reference` | vault and item **names**, not IDs |
| Full item without `--fields` | includes `private_key` |
| Unknown ID in the input | valid items printed, then `isn't an item`, exit 1 |
| `recipients` (6 keys): bulk `item get -` vs one `read` per key | no faster, ~2.1 s both; `item list` alone takes ~1.1–1.5 s |
| Single `op read` | ~0.85 s as the only read, so the first call pays a one-off cost; later reads are much faster |
| `op item get -backup --vault V` (old argument order) | `unknown shorthand flag: 'b' in -backup` |
| `op item get --vault V --format json -- -backup` | resolves the item |
| `op --account A item get … -- -backup` | resolves the item |
| `op item get … -- -backup --account A` | `expected at most 1 arguments but got 3`, exit 1 |

## Earlier partial run

2026-11-07, `op` 2.42.0, age v1.3.2, macOS — partial run for the config-key and item-title fixes
(steps 8 and 9); all passed:

| Check | Result |
|---|---|
| `recipients` lists an item titled `age-test/slash` | `op://TEMP/age-test/slash` |
| `identity --key` with `/` in the title | real `op item get` resolves it |
| Decrypt with the pinned and the default identity | both decrypt |
| Unknown config key, CLI mode | `unknown key "log-file"` |
| Unknown config key, plugin mode | shown by age |

## Previous full run

2026-09-27, `op` 2.39.0, age v1.3.2, macOS — all checks passed:

| Check | Result |
|---|---|
| `additional_information` is the `SHA256:…` fingerprint | confirmed |
| Not-found stderr contains `isn't an item` / `isn't a vault` | confirmed (`read`, `item get`, unknown vault) |
| `recipients` (text and `--json`) | only items of the configured vault |
| Decrypt with `-j onepassword` | one `item list` + one `read`; log names only the target item |
| Pinned identity | exactly one `read`, no list; identity file mode `0600` |
| File encrypted to a key not in 1Password | no private-key read; "no identity matched" |
| Setup error in plugin mode | shown by age (not only in the discarded plugin stderr) |
| App locked, unlock approved | waits at the prompt, then decrypts |
| App locked, prompt dismissed | fails fast with op's "authorization prompt dismissed" |

## Checklist

Use a vault that holds only a test SSH key, and point the plugin at it with
`AGE_PLUGIN_ONEPASSWORD_VAULT` or `vault:` in the config file.

1. Confirm the two facts the code relies on:

   ```sh
   op item list --categories "SSH Key" --vault <vault> --format json \
     | jq '.[] | {id, title, category, vault, additional_information}'
   op read "op://<vaultID>/doesnotexist/private key?ssh-format=openssh"
   op item get doesnotexist --vault <vault> --format json
   op item list --categories "SSH Key" --vault nosuchvault --format json
   ```

   - `additional_information` must be `SHA256:…` (the SSH public key fingerprint): it is how
     the plugin matches a file's stanza tag to an item.
   - The three errors must contain `isn't an item` / `isn't a vault`: `isNotFound` in
     `internal/onepassword/op.go` matches these phrases. Keep `fakeop` messages in sync.
   - Error hints (`internal/onepassword/hints.go`) match phrases in op's stderr. Only
     `authorization prompt dismissed` is confirmed (step 7). When you see a real
     not-signed-in, desktop-app or network error, check that its hint appears and add
     the phrase if not.

2. Create a test SSH Key item if the vault has none (check `op item create --help` for your
   `op` version):

   ```sh
   op item create --category ssh --title age-test --vault <vault> --ssh-generate-key ed25519
   ```

3. List recipients and encrypt a test file:

   ```sh
   age-plugin-onepassword recipients
   age-plugin-onepassword recipients --json
   echo "hello from 1Password" > secret.txt
   age -r "$(op read 'op://<vault>/age-test/public key')" -o secret.age secret.txt
   ```

4. Decrypt with the default identity and debug logging:

   ```sh
   AGE_PLUGIN_ONEPASSWORD_LOG_FILE=/tmp/aop.log AGE_PLUGIN_ONEPASSWORD_LOG_LEVEL=debug \
     age -d -j onepassword secret.age
   cat /tmp/aop.log
   ```

   Expect at most one approval prompt, one `item list` and one `read` in the log, and only the
   test item named. The log must contain no key material.

5. Repeat with a pinned identity; the log must show a single `read` and no `item list`:

   ```sh
   age-plugin-onepassword identity --key "op://<vault>/age-test" -o op.id
   age -d -i op.id secret.age
   ```

6. Encrypt to a key that is not in 1Password and decrypt with `-j onepassword`; expect
   "no identity matched" and no `read` in the log:

   ```sh
   ssh-keygen -q -t ed25519 -N '' -f foreign
   echo hi | age -r "$(cat foreign.pub)" -o foreign.age
   age -d -j onepassword foreign.age
   ```

7. Lock the 1Password app and decrypt twice: once approving the unlock prompt (decrypts), once
   dismissing it (clear error, no hang, no stack trace).

8. Create items whose titles contain `/` or start with `-` and pin them by name; all decrypts
   must work:

   ```sh
   op item create --category ssh --title "age-test/slash" --vault <vault> --ssh-generate-key ed25519
   age-plugin-onepassword recipients | grep slash
   age-plugin-onepassword identity --key "op://<vault>/age-test/slash" -o slash.id
   pub=$(age-plugin-onepassword recipients --json \
     | jq -r '.[] | select(.item=="age-test/slash") | .public_key')
   echo hi | age -r "$pub" -o slash.age
   age -d -i slash.id slash.age
   age -d -j onepassword slash.age

   op item create --category ssh --title=-backup --vault <vault> --ssh-generate-key ed25519
   age-plugin-onepassword identity --key "op://<vault>/-backup" -o dash.id
   pub=$(age-plugin-onepassword recipients --json \
     | jq -r '.[] | select(.item=="-backup") | .public_key')
   echo hi | age -r "$pub" -o dash.age
   age -d -i dash.id dash.age
   ```

   `--title=-backup` needs the `=` form: `op` reads a separate `-backup` as a flag. For the same
   reason the plugin passes the item after `--` and `--account` before the subcommand.

9. Put an unknown key in the config file; both modes must name it:

   ```sh
   mkdir -p /tmp/xdg/age-plugin-onepassword
   printf 'log-file: /tmp/x.log\n' > /tmp/xdg/age-plugin-onepassword/config.yaml
   XDG_CONFIG_HOME=/tmp/xdg age-plugin-onepassword recipients
   XDG_CONFIG_HOME=/tmp/xdg age -d -j onepassword secret.age
   ```

   Expect `unknown key "log-file"` both times; in plugin mode age itself prints it.

10. Post-quantum age key. Create the item with the README snippet (title `age-pq-test`), then
    confirm the facts the code relies on:

    ```sh
    op item list --categories Password --tags age/pq --vault <vault> --format json | jq '.[].title'
    op item get age-pq-test --vault <vault> --format json | jq '{category, tags}'
    op read "op://<vault>/age-pq-test/recipient"
    ```

    - `item list` must return the item. Also create a Password item tagged `age/pq/old`:
      `op item list --tags age/pq` returns it too (nested tags), but `recipients` must not list it
      or report a skipped item.
    - `item get` must show `"category": "PASSWORD"` and `"tags": ["age/pq"]`.
    - The README snippet must not leave a file behind or show the secret in `ps`.

    Then list, pin and decrypt:

    ```sh
    age-plugin-onepassword recipients | grep age1pq1
    age-plugin-onepassword identity --key "op://<vault>/age-pq-test" -o pq.id
    echo hi | age -r "$(op read 'op://<vault>/age-pq-test/recipient')" -o pq.age
    AGE_PLUGIN_ONEPASSWORD_LOG_FILE=/tmp/aop.log AGE_PLUGIN_ONEPASSWORD_LOG_LEVEL=debug \
      age -d -i pq.id pq.age
    age -d -i pq.id secret.age   # SSH file: expect "no identity matched", no read in the log
    ```

    Expect one approval prompt and a single `read` of the `password` field for `pq.age`, no
    PQ warning from age, and no key material in the log.

11. Create an item whose title contains a newline and an escape sequence (#21). 1Password
    stores such titles unchanged; the plugin must replace the control characters with `?`:

    ```sh
    op item create --category ssh --vault <vault> --ssh-generate-key ed25519 \
      --title="$(printf 'age-test-ctrl\nAGE-PLUGIN-ONEPASSWORD-1FAKE\033[31m')"
    id=$(op item list --categories "SSH Key" --vault <vault> --format json \
      | jq -r '.[] | select(.title | startswith("age-test-ctrl")) | .id')
    age-plugin-onepassword identity --key "op://<vault>/$id" -o ctrl.id
    cat ctrl.id
    age-plugin-onepassword recipients | cat -v
    ```

    - `ctrl.id` must have one `# Item: <vault>/age-test-ctrl?AGE-PLUGIN-ONEPASSWORD-1FAKE?[31m`
      line and exactly one `AGE-PLUGIN-ONEPASSWORD-1…` line.
    - `recipients` must print the item on one line, with no `^[` and no change of terminal color.

12. Check that `op` errors never quote a field value (#23). The plugin puts `op`'s stderr, capped
    at 512 bytes, into its errors, which reach the terminal, age and the log file. Use a
    throwaway Password item with a known fake value:

    ```sh
    id=$(op item create --category password --vault <vault> --title age-test-stderr \
      'password=CANARY-NOT-A-SECRET' --format json | jq -r .id)
    for f in 'password?ssh-format=openssh' nosuchfield 'password?attribute=otp'; do
      op read "op://<vault>/$id/$f" 2>&1 >/dev/null
    done | grep -c CANARY
    op read "op://<vault>/aaaaaaaaaaaaaaaaaaaaaaaaaa/password" 2>&1 >/dev/null
    op item delete --vault <vault> "$id"
    ```

    Expect `0` from `grep -c`, and error lines that name only the reference, IDs and labels.
    `op` refuses to create an SSH item with a malformed private key, so that case can't be
    checked.

13. Delete the test files and, if you created them, the test items:
    `op item delete age-test --vault <vault>` and
    `op item delete "age-test/slash" --vault <vault>` and
    `op item delete --vault <vault> -- -backup` and
    `op item delete age-pq-test --vault <vault>` and
    `op item delete --vault <vault> "$id"` (the `age-test-ctrl` item).
