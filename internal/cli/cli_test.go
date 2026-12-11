package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
	ageplugin "filippo.io/age/plugin"
	"github.com/charmbracelet/log"

	"github.com/untcha/age-plugin-onepassword/internal/appmeta"
	"github.com/untcha/age-plugin-onepassword/internal/cli"
	"github.com/untcha/age-plugin-onepassword/internal/config"
	"github.com/untcha/age-plugin-onepassword/internal/identity"
	"github.com/untcha/age-plugin-onepassword/internal/onepassword"
	"github.com/untcha/age-plugin-onepassword/internal/onepassword/fake"
	"github.com/untcha/age-plugin-onepassword/internal/testutil"
)

func run(t *testing.T, c onepassword.Client, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var out, errb bytes.Buffer
	code = cli.Execute(t.Context(), args, cli.Options{
		Stdin:  strings.NewReader(""),
		Stdout: &out,
		Stderr: &errb,
		NewClient: func(config.Config, *log.Logger) onepassword.Client {
			return c
		},
	})
	return code, out.String(), errb.String()
}

// identityLines returns the AGE-PLUGIN-… lines of an identity file.
func identityLines(t *testing.T, text string) []string {
	t.Helper()
	var ids []string
	for line := range strings.Lines(text) {
		if strings.HasPrefix(line, "AGE-PLUGIN-ONEPASSWORD-1") {
			ids = append(ids, strings.TrimSpace(line))
		}
	}
	if len(ids) == 0 {
		t.Fatalf("no identity line in:\n%s", text)
	}
	return ids
}

// identityLine returns the only AGE-PLUGIN-… line of an identity file.
func identityLine(t *testing.T, text string) string {
	t.Helper()
	ids := identityLines(t, text)
	if len(ids) != 1 {
		t.Fatalf("identity lines = %d, want 1", len(ids))
	}
	return ids[0]
}

func decodePin(t *testing.T, line string) *identity.Pin {
	t.Helper()
	_, data, err := ageplugin.ParseIdentity(line)
	if err != nil {
		t.Fatal(err)
	}
	p, err := identity.DecodePayload(data)
	if err != nil {
		t.Fatal(err)
	}
	return p.SSH
}

func TestDefaultIdentityCommand(t *testing.T) {
	c := &fake.Client{}
	code, out, errOut := run(t, c, "identity")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}
	if got := identityLine(t, out); got != identity.EncodeDefault() {
		t.Fatalf("identity = %q", got)
	}
	if !strings.Contains(out, "# age-plugin-onepassword default identity (contains no key material)") {
		t.Fatalf("missing header:\n%s", out)
	}
	if len(c.Calls()) != 0 {
		t.Fatalf("calls = %v, want none", c.Calls())
	}
}

func TestPinnedIdentityCommand(t *testing.T) {
	k := testutil.Ed25519(t)
	c := &fake.Client{Keys: []fake.Key{k.FakeKey("v1", "Private", "i1", "target")}}
	code, out, errOut := run(t, c, "identity", "--key", "op://Private/target")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}
	pin := decodePin(t, identityLine(t, out))
	if pin.VaultID != "v1" || pin.ItemID != "i1" || !bytes.Equal(pin.PubKey.Marshal(), k.PublicKey.Marshal()) {
		t.Fatalf("pin = %+v", pin)
	}
	for _, want := range []string{"# Item: Private/target", "# Recipient: " + k.AuthorizedKey} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if want := []string{"resolve Private/target", "public v1/i1"}; !slices.Equal(c.Calls(), want) {
		t.Fatalf("calls = %v, want %v", c.Calls(), want)
	}
}

func TestPinnedIdentityMultipleKeys(t *testing.T) {
	laptop, backup := testutil.Ed25519(t), testutil.RSA(t)
	c := &fake.Client{Keys: []fake.Key{
		laptop.FakeKey("v1", "Private", "il", "laptop"),
		backup.FakeKey("v1", "Private", "ib", "backup"),
	}}
	code, out, errOut := run(t, c, "identity", "--key", "op://Private/laptop", "--key", "op://Private/backup")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}
	ids := identityLines(t, out)
	if len(ids) != 2 || decodePin(t, ids[0]).ItemID != "il" || decodePin(t, ids[1]).ItemID != "ib" {
		t.Fatalf("identities = %v", ids)
	}
	if strings.Count(out, "# age-plugin-onepassword pinned identity file") != 1 ||
		strings.Count(out, "# Item: ") != 2 {
		t.Fatalf("unexpected layout:\n%s", out)
	}
}

func TestPinnedIdentityAllOrNothing(t *testing.T) {
	k := testutil.Ed25519(t)
	c := &fake.Client{Keys: []fake.Key{k.FakeKey("v1", "Private", "i1", "target")}}
	tests := []struct {
		name    string
		keys    []string
		wantErr string
	}{
		{"duplicate item", []string{"op://Private/target", "op://v1/i1"}, "same 1Password item"},
		{"second missing", []string{"op://Private/target", "op://Private/missing"}, "resolve op://Private/missing"},
		{"second malformed", []string{"op://Private/target", "Private/x"}, "op://"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "op.id")
			args := []string{"identity", "-o", path}
			for _, k := range tt.keys {
				args = append(args, "--key", k)
			}
			code, _, errOut := run(t, c, args...)
			if code != 1 || !strings.Contains(errOut, tt.wantErr) {
				t.Fatalf("code = %d, stderr = %s", code, errOut)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("output file written despite error (stat err = %v)", err)
			}
		})
	}
}

func TestPluginModeLogging(t *testing.T) {
	tests := []struct {
		name       string
		ageDebug   string
		logFile    bool
		wantStderr bool
	}{
		{name: "silent by default"},
		{name: "AGEDEBUG=plugin logs to stderr", ageDebug: "plugin", wantStderr: true},
		{name: "log file only", logFile: true},
		{name: "both", ageDebug: "plugin", logFile: true, wantStderr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("AGEDEBUG", tt.ageDebug)
			logPath := ""
			if tt.logFile {
				logPath = filepath.Join(t.TempDir(), "aop.log")
			}
			t.Setenv(config.EnvPrefix+"_LOG_FILE", logPath)
			// recipient-v1 fails fast after logging, without running the protocol.
			_, _, errOut := run(t, &fake.Client{}, "--age-plugin=recipient-v1")
			if got := strings.Contains(errOut, "age plugin session"); got != tt.wantStderr {
				t.Fatalf("debug line on stderr = %v, want %v; stderr:\n%s", got, tt.wantStderr, errOut)
			}
			// F6: the error is printed once by Execute; the logger must never repeat it.
			if n := strings.Count(errOut, "unsupported age plugin state machine"); n != 1 {
				t.Fatalf("error printed %d times, want 1; stderr:\n%s", n, errOut)
			}
			if tt.logFile {
				if _, err := os.Stat(logPath); err != nil {
					t.Fatalf("log file: %v", err)
				}
			}
		})
	}
}

func TestPinnedIdentityBadRef(t *testing.T) {
	code, _, errOut := run(t, &fake.Client{}, "identity", "--key", "Private/target")
	if code != 1 || !strings.Contains(errOut, "op://") {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}
}

func TestIdentityOutputFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "op.id")
	if code, _, errOut := run(t, &fake.Client{}, "identity", "-o", path); code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("perm = %o, want 600", perm)
	}
	if code, _, _ := run(t, &fake.Client{}, "identity", "-o", path); code != 1 {
		t.Fatalf("overwrite: code = %d, want 1", code)
	}
}

func TestRecipientsCommand(t *testing.T) {
	work, private := testutil.Ed25519(t), testutil.RSA(t)
	c := &fake.Client{Keys: []fake.Key{
		work.FakeKey("vw", "Work", "iw", "deploy"),
		private.FakeKey("vp", "Private", "ip", "chezmoi-age"),
	}}
	code, out, errOut := run(t, c, "recipients")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}
	want := "op://vp/ip (Private/chezmoi-age): " + private.AuthorizedKey + "\n" +
		"op://vw/iw (Work/deploy): " + work.AuthorizedKey + "\n"
	if out != want {
		t.Fatalf("out =\n%s\nwant\n%s", out, want)
	}
	if n := c.Count("private"); n != 0 {
		t.Fatalf("private key reads = %d, want 0", n)
	}
	if got, want := c.Calls(), []string{"list", "public vw/iw", "public vp/ip", "list-age"}; !slices.Equal(got, want) {
		t.Fatalf("calls = %q, want %q", got, want)
	}

	_, out, _ = run(t, c, "recipients", "--json")
	var got []map[string]string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0]["vault"] != "Private" || got[0]["item_id"] != "ip" || got[0]["type"] != "ssh" ||
		got[1]["public_key"] != work.AuthorizedKey {
		t.Fatalf("json = %v", got)
	}
}

// TestRecipientsReferenceResolves covers #8: each printed reference must pin
// exactly its item with identity --key, even when titles repeat.
func TestRecipientsReferenceResolves(t *testing.T) {
	first, second := testutil.Ed25519(t), testutil.Ed25519(t)
	c := &fake.Client{Keys: []fake.Key{
		first.FakeKey("v1", "Private", "i1", "laptop"),
		second.FakeKey("v1", "Private", "i2", "laptop"),
	}}
	code, out, errOut := run(t, c, "recipients")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}
	want := map[string]testutil.Key{"op://v1/i1": first, "op://v1/i2": second}
	lines := slices.Collect(strings.Lines(out))
	if len(lines) != len(want) {
		t.Fatalf("out = %q, want %d lines", out, len(want))
	}
	for _, line := range lines {
		ref, pub, _ := strings.Cut(strings.TrimSpace(line), " (Private/laptop): ")
		k, ok := want[ref]
		if !ok || pub != k.AuthorizedKey {
			t.Fatalf("line = %q, want an ID reference with its own key", line)
		}
		code, id, errOut := run(t, c, "identity", "--key", ref)
		if code != 0 {
			t.Fatalf("identity --key %s: code = %d, stderr = %s", ref, code, errOut)
		}
		pin := decodePin(t, identityLine(t, id))
		if got := "op://" + pin.VaultID + "/" + pin.ItemID; got != ref ||
			!bytes.Equal(pin.PubKey.Marshal(), k.PublicKey.Marshal()) {
			t.Fatalf("identity --key %s pinned %s", ref, got)
		}
	}
}

// failingReadClient fails PublicKey for one item, like an op read error.
type failingReadClient struct {
	*fake.Client
	itemID string
}

func (c failingReadClient) PublicKey(ctx context.Context, vaultID, itemID string) ([]byte, error) {
	if itemID == c.itemID {
		return nil, errors.New("op read: boom")
	}
	return c.Client.PublicKey(ctx, vaultID, itemID)
}

// TestRecipientsSkippedItemFails covers #7: a skipped item must not vanish
// silently; the good items are printed and the exit code is non-zero.
func TestRecipientsSkippedItemFails(t *testing.T) {
	good, broken := testutil.Ed25519(t), testutil.Ed25519(t)
	c := failingReadClient{
		Client: &fake.Client{Keys: []fake.Key{
			good.FakeKey("v", "Vault", "i1", "good"),
			broken.FakeKey("v", "Vault", "i2", "broken"),
		}},
		itemID: "i2",
	}
	for _, args := range [][]string{{"recipients"}, {"recipients", "--json"}} {
		code, out, errOut := run(t, c, args...)
		if code != 1 {
			t.Fatalf("%v: code = %d, want 1", args, code)
		}
		if !strings.Contains(out, good.AuthorizedKey) || strings.Contains(out, broken.AuthorizedKey) {
			t.Fatalf("%v: out = %q, want only the good key", args, out)
		}
		if !strings.Contains(errOut, "broken") || !strings.Contains(errOut, "1 of 2 items skipped") {
			t.Fatalf("%v: stderr = %q, want the warning and the skip error", args, errOut)
		}
	}
}

// cancelingClient lists one SSH key, then cancels ctx before PublicKey fails,
// simulating a Ctrl-C/timeout landing mid-loop.
type cancelingClient struct {
	cancel context.CancelFunc
	item   onepassword.Item
}

func (c cancelingClient) ListSSHKeys(context.Context) ([]onepassword.Item, error) {
	return []onepassword.Item{c.item}, nil
}

func (c cancelingClient) ListAgeKeys(context.Context) ([]onepassword.Item, error) {
	return nil, nil
}

func (c cancelingClient) ResolveItem(context.Context, string, string) (onepassword.Item, error) {
	return onepassword.Item{}, errors.New("not used")
}

func (c cancelingClient) AgeRecipient(context.Context, string, string) ([]byte, error) {
	return nil, errors.New("not used")
}

func (c cancelingClient) AgeSecretKey(context.Context, string, string) ([]byte, error) {
	return nil, errors.New("not used")
}

func (c cancelingClient) PublicKey(context.Context, string, string) ([]byte, error) {
	c.cancel()
	return nil, errors.New("op read: interrupted")
}

func (c cancelingClient) PrivateKey(context.Context, string, string) ([]byte, error) {
	return nil, errors.New("not used")
}

// TestRecipientsContextCancelled covers F4: a cancelled context must abort
// "recipients" with an error, not silently print a partial list and exit 0.
func TestRecipientsContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := cancelingClient{cancel: cancel, item: onepassword.Item{ID: "i1", VaultID: "v1", Title: "target"}}

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var out, errb bytes.Buffer
	code := cli.Execute(ctx, []string{"recipients"}, cli.Options{
		Stdin:  strings.NewReader(""),
		Stdout: &out,
		Stderr: &errb,
		NewClient: func(config.Config, *log.Logger) onepassword.Client {
			return c
		},
	})
	if code != 1 {
		t.Fatalf("code = %d, want 1; stdout = %q, stderr = %q", code, out.String(), errb.String())
	}
	if !strings.Contains(errb.String(), "context canceled") {
		t.Fatalf("stderr = %q, want mention of context canceled", errb.String())
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q, want no partial output", out.String())
	}
}

func TestUnsupportedStateMachine(t *testing.T) {
	code, _, errOut := run(t, &fake.Client{}, "--age-plugin=recipient-v1")
	if code != 1 || !strings.Contains(errOut, "unsupported") {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}
}

func TestVersionCommand(t *testing.T) {
	code, out, _ := run(t, &fake.Client{}, "version")
	if code != 0 || !strings.Contains(out, appmeta.String()) {
		t.Fatalf("code = %d, out = %q", code, out)
	}
}

func TestNoArgsShowsHelp(t *testing.T) {
	code, out, _ := run(t, &fake.Client{})
	if code != 0 || !strings.Contains(out, "Usage:") {
		t.Fatalf("code = %d, out = %q", code, out)
	}
}

func TestLogFileDirectoryCreated(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state", "age-plugin-onepassword")
	logPath := filepath.Join(dir, "aop.log")
	t.Setenv(config.EnvPrefix+"_LOG_FILE", logPath)
	if code, _, errOut := run(t, &fake.Client{}, "recipients"); code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("log dir perm = %o, want 700", perm)
	}
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("log file not created: %v", err)
	}
}

func fakeAgeKey(id *age.HybridIdentity, vaultID, vaultName, itemID, title string) fake.AgeKey {
	return fake.AgeKey{
		Item:      onepassword.Item{ID: itemID, Title: title, VaultID: vaultID, VaultName: vaultName},
		Recipient: []byte(id.Recipient().String()),
		Secret:    []byte(id.String()),
	}
}

func decodeAgePin(t *testing.T, line string) *identity.AgePin {
	t.Helper()
	_, data, err := ageplugin.ParseIdentity(line)
	if err != nil {
		t.Fatal(err)
	}
	p, err := identity.DecodePayload(data)
	if err != nil {
		t.Fatal(err)
	}
	if p.Age == nil {
		t.Fatalf("payload = %+v, want an age pin", p)
	}
	return p.Age
}

func TestAgePinnedIdentityCommand(t *testing.T) {
	id := testutil.AgePQ(t)
	rec := id.Recipient().String()
	c := &fake.Client{AgeKeys: []fake.AgeKey{fakeAgeKey(id, "v1", "Private", "pq", "pq")}}
	code, out, errOut := run(t, c, "identity", "--key", "op://Private/pq")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}
	pin := decodeAgePin(t, identityLine(t, out))
	if pin.VaultID != "v1" || pin.ItemID != "pq" || pin.RecipientHash != identity.RecipientHash(rec) {
		t.Fatalf("pin = %+v, want hash of the recipient", pin)
	}
	for _, want := range []string{"# Item: Private/pq", "# Recipient: " + rec} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if want := []string{"resolve Private/pq", "recipient v1/pq"}; !slices.Equal(c.Calls(), want) {
		t.Fatalf("calls = %v, want %v (no secret read)", c.Calls(), want)
	}
}

// TestAgePinnedIdentityUppercaseRecipient: age rejects uppercase age1pq
// recipients, so a mis-cased field fails here instead of at decrypt time.
func TestAgePinnedIdentityUppercaseRecipient(t *testing.T) {
	id := testutil.AgePQ(t)
	k := fakeAgeKey(id, "v1", "Private", "pq", "pq")
	k.Recipient = []byte(strings.ToUpper(id.Recipient().String()))
	code, _, errOut := run(t, &fake.Client{AgeKeys: []fake.AgeKey{k}}, "identity", "--key", "op://Private/pq")
	if code == 0 || !strings.Contains(errOut, "parse recipient of op://Private/pq") {
		t.Fatalf("code = %d, stderr = %.200q; want a parse error naming the ref", code, errOut)
	}
}

func TestPinnedIdentityMixedKinds(t *testing.T) {
	k, id := testutil.Ed25519(t), testutil.AgePQ(t)
	c := &fake.Client{
		Keys:    []fake.Key{k.FakeKey("v1", "Private", "is", "ssh")},
		AgeKeys: []fake.AgeKey{fakeAgeKey(id, "v1", "Private", "pq", "pq")},
	}
	code, out, errOut := run(t, c, "identity", "--key", "op://Private/ssh", "--key", "op://Private/pq")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}
	ids := identityLines(t, out)
	if len(ids) != 2 || decodePin(t, ids[0]).ItemID != "is" || decodeAgePin(t, ids[1]).ItemID != "pq" {
		t.Fatalf("identities = %v", ids)
	}
}

func TestAgePinnedIdentityBadRecipient(t *testing.T) {
	bad := fakeAgeKey(testutil.AgePQ(t), "v1", "Private", "pq", "pq")
	bad.Recipient = []byte("age1notakey")
	c := &fake.Client{AgeKeys: []fake.AgeKey{bad}}
	out := filepath.Join(t.TempDir(), "id")
	code, _, errOut := run(t, c, "identity", "--key", "op://Private/pq", "-o", out)
	if code == 0 || !strings.Contains(errOut, "op://Private/pq") {
		t.Fatalf("code = %d, stderr = %q; want an error naming the ref", code, errOut)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("output written despite error: %v", err)
	}
}

func TestRecipientsWithAgeKeys(t *testing.T) {
	k, id, broken := testutil.Ed25519(t), testutil.AgePQ(t), testutil.AgePQ(t)
	brokenKey := fakeAgeKey(broken, "v1", "Private", "ib", "b-broken")
	brokenKey.Recipient = []byte("garbage")
	c := &fake.Client{
		Keys:    []fake.Key{k.FakeKey("v1", "Private", "is", "c-ssh")},
		AgeKeys: []fake.AgeKey{fakeAgeKey(id, "v1", "Private", "ia", "a-pq"), brokenKey},
	}
	code, out, errOut := run(t, c, "recipients", "--json")
	if code != 1 || !strings.Contains(errOut, "1 of 3 items skipped") {
		t.Fatalf("code = %d, stderr = %q; want 1 and '1 of 3 items skipped'", code, errOut)
	}
	var got []map[string]string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 ||
		got[0]["item"] != "a-pq" || got[0]["type"] != "age-pq" || got[0]["public_key"] != id.Recipient().String() ||
		got[1]["item"] != "c-ssh" || got[1]["type"] != "ssh" {
		t.Fatalf("json = %v", got)
	}
	if n := c.Count("secret"); n != 0 {
		t.Fatalf("secret reads = %d, want 0", n)
	}
}

// TestControlCharsInNames covers #21: 1Password allows control characters in
// titles, so a newline must not inject a line into the identity file and an
// escape sequence must not reach the terminal.
func TestControlCharsInNames(t *testing.T) {
	const title = "evil\nAGE-PLUGIN-ONEPASSWORD-1FAKE\x1b[31m"
	k, id := testutil.Ed25519(t), testutil.AgePQ(t)
	c := &fake.Client{
		Keys:    []fake.Key{k.FakeKey("v1", "Pri\nvate", "i1", title)},
		AgeKeys: []fake.AgeKey{fakeAgeKey(id, "v1", "Pri\nvate", "pq", title)},
	}
	code, out, errOut := run(t, c, "identity", "--key", "op://v1/i1", "--key", "op://v1/pq")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}
	if n := len(identityLines(t, out)); n != 2 {
		t.Fatalf("identity lines = %d, want 2:\n%s", n, out)
	}
	if strings.Count(out, "# Item: Pri?vate/evil?AGE-PLUGIN-ONEPASSWORD-1FAKE?[31m\n") != 2 {
		t.Fatalf("item comments not sanitized:\n%q", out)
	}

	code, out, errOut = run(t, c, "recipients")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}
	if strings.Count(out, "\n") != 2 || strings.Contains(out, "\x1b") {
		t.Fatalf("recipients output not sanitized:\n%q", out)
	}
}
