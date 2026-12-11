package onepassword_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/untcha/age-plugin-onepassword/internal/onepassword"
	"github.com/untcha/age-plugin-onepassword/internal/testutil"
)

var fakeOp string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "fakeop")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fakeOp, err = testutil.BuildFakeOp(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// setup points fakeop at fixtures and returns the call-log path.
func setup(t *testing.T, fixtures string) string {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "op.log")
	t.Setenv("FAKEOP_DIR", fixtures)
	t.Setenv("FAKEOP_LOG", logPath)
	t.Setenv("FAKEOP_FAIL", "")
	t.Setenv("FAKEOP_SLEEP", "")
	return logPath
}

func calls(t *testing.T, logPath string) []string {
	t.Helper()
	b, err := os.ReadFile(logPath) //nolint:gosec // G304: test log path built by setup().
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func newClient(opts onepassword.OpOptions) *onepassword.OpClient {
	opts.Bin = fakeOp
	return onepassword.NewOpClient(opts)
}

func twoVaults(t *testing.T) (dir string, work, private testutil.Key) {
	t.Helper()
	work, private = testutil.Ed25519(t), testutil.Ed25519(t)
	dir = testutil.WriteFakeOpDir(t,
		testutil.OpItem{Key: work, VaultID: "vwork", VaultName: "Work", ItemID: "iwork", Title: "work-key"},
		testutil.OpItem{Key: private, VaultID: "vpriv", VaultName: "Private", ItemID: "ipriv", Title: "private-key"},
	)
	return dir, work, private
}

func TestOpListSSHKeys(t *testing.T) {
	dir, work, private := twoVaults(t)
	const base = "item list --categories SSH Key --format json"
	tests := []struct {
		name     string
		opts     onepassword.OpOptions
		wantIDs  []string
		wantCall string
	}{
		{"all vaults", onepassword.OpOptions{}, []string{"iwork", "ipriv"}, base},
		{"vault scope", onepassword.OpOptions{Vault: "Work"}, []string{"iwork"}, base + " --vault Work"},
		{"account", onepassword.OpOptions{Account: "acme"}, []string{"iwork", "ipriv"}, "--account acme " + base},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logPath := setup(t, dir)
			items, err := newClient(tt.opts).ListSSHKeys(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, it := range items {
				ids = append(ids, it.ID)
			}
			if !slices.Equal(ids, tt.wantIDs) {
				t.Fatalf("ids = %v, want %v", ids, tt.wantIDs)
			}
			if got := calls(t, logPath); !slices.Equal(got, []string{tt.wantCall}) {
				t.Fatalf("calls = %q, want %q", got, tt.wantCall)
			}
		})
	}
	t.Run("field mapping", func(t *testing.T) {
		setup(t, dir)
		items, err := newClient(onepassword.OpOptions{}).ListSSHKeys(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		want := []onepassword.Item{
			{
				Kind:        onepassword.KindSSHKey,
				ID:          "iwork",
				Title:       "work-key",
				VaultID:     "vwork",
				VaultName:   "Work",
				Fingerprint: work.Fingerprint(),
			},
			{
				Kind:        onepassword.KindSSHKey,
				ID:          "ipriv",
				Title:       "private-key",
				VaultID:     "vpriv",
				VaultName:   "Private",
				Fingerprint: private.Fingerprint(),
			},
		}
		if !slices.Equal(items, want) {
			t.Fatalf("items = %+v, want %+v", items, want)
		}
	})
}

func TestOpListSSHKeysBadJSON(t *testing.T) {
	tests := []struct {
		name    string
		json    string
		wantIDs []string
		wantErr string
	}{
		{
			name: "invalid items dropped",
			json: `[{"id":"","title":"broken","category":"SSH_KEY","vault":{"id":"v"}},` +
				`{"id":"ok1","title":"ok","category":"SSH_KEY","vault":{"id":"v1","name":"V"}}]`,
			wantIDs: []string{"ok1"},
		},
		{name: "malformed", json: "not json", wantErr: "decode op item list"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "items.json"), []byte(tt.json), 0o600); err != nil {
				t.Fatal(err)
			}
			setup(t, dir)
			items, err := newClient(onepassword.OpOptions{}).ListSSHKeys(t.Context())
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(items) != len(tt.wantIDs) || items[0].ID != tt.wantIDs[0] {
				t.Fatalf("items = %+v, want IDs %v", items, tt.wantIDs)
			}
		})
	}
}

func TestOpResolveItem(t *testing.T) {
	dir, _, _ := twoVaults(t)
	setup(t, dir)
	c := newClient(onepassword.OpOptions{})
	for _, ref := range [][2]string{{"Work", "work-key"}, {"vwork", "iwork"}} {
		it, err := c.ResolveItem(t.Context(), ref[0], ref[1])
		if err != nil {
			t.Fatal(err)
		}
		if it.ID != "iwork" || it.VaultID != "vwork" || it.VaultName != "Work" || it.Kind != onepassword.KindSSHKey {
			t.Fatalf("resolve %v = %+v", ref, it)
		}
	}
	if _, err := c.ResolveItem(t.Context(), "Work", "nope"); !errors.Is(err, onepassword.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

// TestOpResolveItemDashTitle covers #9: a title starting with "-" must not
// be parsed as a flag by op, also with --account set.
func TestOpResolveItemDashTitle(t *testing.T) {
	dir := testutil.WriteFakeOpDir(
		t,
		testutil.OpItem{
			Key:       testutil.Ed25519(t),
			VaultID:   "vtemp",
			VaultName: "TEMP",
			ItemID:    "idash",
			Title:     "-backup",
		},
	)
	logPath := setup(t, dir)
	it, err := newClient(onepassword.OpOptions{Account: "acme"}).ResolveItem(t.Context(), "TEMP", "-backup")
	if err != nil {
		t.Fatal(err)
	}
	if it.ID != "idash" {
		t.Fatalf("resolve = %+v, want item idash", it)
	}
	want := []string{"--account acme item get --vault TEMP --format json -- -backup"}
	if got := calls(t, logPath); !slices.Equal(got, want) {
		t.Fatalf("calls = %q, want %q", got, want)
	}
}

func TestOpResolveItemWrongCategory(t *testing.T) {
	for _, items := range []string{
		`[{"id":"i1","title":"login","category":"LOGIN","vault":{"id":"v1","name":"V"}}]`,
		`[{"id":"i1","title":"login","category":"PASSWORD","vault":{"id":"v1","name":"V"}}]`,
		`[{"id":"i1","title":"login","category":"PASSWORD","tags":["age"],"vault":{"id":"v1","name":"V"}}]`,
		`[{"id":"i1","title":"login","category":"LOGIN","tags":["age/pq"],"vault":{"id":"v1","name":"V"}}]`,
		`[{"id":"i1","title":"login","category":"PASSWORD","tags":["age/pq/old"],"vault":{"id":"v1","name":"V"}}]`,
	} {
		resolveWrongCategory(t, items)
	}
}

func resolveWrongCategory(t *testing.T, login string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "items.json"), []byte(login), 0o600); err != nil {
		t.Fatal(err)
	}
	setup(t, dir)
	_, err := newClient(onepassword.OpOptions{}).ResolveItem(t.Context(), "V", "login")
	if err == nil || !strings.Contains(err.Error(), "is not an SSH Key or age/pq Password item") {
		t.Fatalf("err = %v, want 'is not an SSH Key or age/pq Password item'", err)
	}
}

func TestOpReadKeys(t *testing.T) {
	dir, work, _ := twoVaults(t)
	logPath := setup(t, dir)
	c := newClient(onepassword.OpOptions{})
	pub, err := c.PublicKey(t.Context(), "vwork", "iwork")
	if err != nil {
		t.Fatal(err)
	}
	if string(pub) != work.AuthorizedKey {
		t.Fatalf("public key = %q, want %q", pub, work.AuthorizedKey)
	}
	priv, err := c.PrivateKey(t.Context(), "vwork", "iwork")
	if err != nil {
		t.Fatal(err)
	}
	if string(priv) != string(work.PrivatePEM) {
		t.Fatal("private key differs from fixture")
	}
	want := []string{
		"read op://vwork/iwork/public key",
		"read op://vwork/iwork/private key?ssh-format=openssh",
	}
	if got := calls(t, logPath); !slices.Equal(got, want) {
		t.Fatalf("calls = %q, want %q", got, want)
	}
	if _, err := c.PrivateKey(t.Context(), "vwork", "missing"); !errors.Is(err, onepassword.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestOpRejectsInvalidIDsWithoutExec(t *testing.T) {
	dir, _, _ := twoVaults(t)
	logPath := setup(t, dir)
	if _, err := newClient(onepassword.OpOptions{}).PrivateKey(t.Context(), "../x", "y"); err == nil {
		t.Fatal("expected error")
	}
	if got := calls(t, logPath); got != nil {
		t.Fatalf("calls = %q, want none", got)
	}
}

// A vault the user cannot reach must count as not found, so age tries the next pin.
func TestOpMissingVaultIsNotFound(t *testing.T) {
	dir, _, _ := twoVaults(t)
	setup(t, dir)
	t.Setenv("FAKEOP_FAIL", `could not read secret 'op://vx/i1/password': "vx" isn't a vault in this account`)
	_, err := newClient(onepassword.OpOptions{}).AgeSecretKey(t.Context(), "vx", "i1")
	if !errors.Is(err, onepassword.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestOpErrorIncludesStderr(t *testing.T) {
	dir, _, _ := twoVaults(t)
	setup(t, dir)
	t.Setenv("FAKEOP_FAIL", "account is not signed in")
	_, err := newClient(onepassword.OpOptions{}).ListSSHKeys(t.Context())
	if err == nil || !strings.Contains(err.Error(), "account is not signed in") ||
		errors.Is(err, onepassword.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

// TestOpLongStderr covers #23: errors carry at most a capped part of op's
// stderr, while not-found detection and hints still see all of it.
func TestOpLongStderr(t *testing.T) {
	filler := strings.Repeat("x", 2000)
	tests := []struct {
		name, stderr string
		check        func(error) bool
	}{
		{"hint", filler + " account is not signed in", func(err error) bool {
			return strings.Contains(err.Error(), "hint: ") && strings.Contains(err.Error(), "op signin")
		}},
		{"not found", filler + ` "vx" isn't a vault in this account`, func(err error) bool {
			return errors.Is(err, onepassword.ErrNotFound)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir, _, _ := twoVaults(t)
			setup(t, dir)
			t.Setenv("FAKEOP_FAIL", tt.stderr)
			_, err := newClient(onepassword.OpOptions{}).AgeSecretKey(t.Context(), "vx", "i1")
			if err == nil || !tt.check(err) {
				t.Fatalf("err = %.200q…, want it detected from the full stderr", err)
			}
			if len(err.Error()) > 1000 || strings.Contains(err.Error(), "isn't a vault") ||
				!strings.Contains(err.Error(), "…") {
				t.Fatalf("err length = %d, want stderr capped with …", len(err.Error()))
			}
		})
	}
}

func TestOpTimeout(t *testing.T) {
	dir, _, _ := twoVaults(t)
	setup(t, dir)
	t.Setenv("FAKEOP_SLEEP", "5s")
	_, err := newClient(onepassword.OpOptions{Timeout: 200 * time.Millisecond}).ListSSHKeys(t.Context())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want DeadlineExceeded", err)
	}
	if !strings.Contains(err.Error(), "hint: ") || !strings.Contains(err.Error(), "200ms") {
		t.Fatalf("err = %q, want a hint naming the 200ms timeout", err)
	}
}

func TestOpErrorHints(t *testing.T) {
	tests := []struct {
		name     string
		stderr   string
		wantHint string // empty: no hint expected
	}{
		{"prompt dismissed", "authorization prompt dismissed, please try again", "approve the 1Password prompt"},
		{
			"not signed in",
			"You are not currently signed in. Please run `op signin --help` for instructions",
			"op signin",
		},
		{"account not signed in", "account is not signed in", "op signin"},
		{"session expired", "session expired, sign in to create a new session", "op signin"},
		{"desktop app", "connecting to desktop app: read: connection reset", "Integrate with 1Password CLI"},
		{
			"network dns",
			"Post \"https://my.1password.com/api\": dial tcp: lookup my.1password.com: no such host",
			"network",
		},
		{"network tls", "Get \"https://my.1password.com/api\": net/http: TLS handshake timeout", "network"},
		{"unknown", "unknown flag: --categoriez", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir, _, _ := twoVaults(t)
			setup(t, dir)
			t.Setenv("FAKEOP_FAIL", tt.stderr)
			_, err := newClient(onepassword.OpOptions{}).ListSSHKeys(t.Context())
			if err == nil || !strings.Contains(err.Error(), tt.stderr) {
				t.Fatalf("err = %v, want it to contain op's stderr", err)
			}
			if tt.wantHint == "" {
				if strings.Contains(err.Error(), "hint:") {
					t.Fatalf("unexpected hint in %q", err)
				}
				return
			}
			if !strings.Contains(err.Error(), "hint: ") || !strings.Contains(err.Error(), tt.wantHint) {
				t.Fatalf("err = %q, want hint containing %q", err, tt.wantHint)
			}
		})
	}
}

func ageVault(t *testing.T) (dir string, id *age.HybridIdentity) {
	t.Helper()
	id = testutil.AgePQ(t)
	dir = testutil.WriteFakeOpDir(
		t,
		testutil.OpItem{Key: testutil.Ed25519(t), VaultID: "v1", VaultName: "Private", ItemID: "ssh", Title: "ssh"},
		testutil.OpItem{Age: id, VaultID: "v1", VaultName: "Private", ItemID: "pq", Title: "pq"},
		testutil.OpItem{Age: testutil.AgePQ(t), VaultID: "v2", VaultName: "Work", ItemID: "pq2", Title: "pq2"},
		// op --tags age/pq also returns nested tags; ListAgeKeys must drop this one.
		testutil.OpItem{
			Age:       testutil.AgePQ(t),
			VaultID:   "v1",
			VaultName: "Private",
			ItemID:    "old",
			Title:     "old",
			Tag:       "age/pq/old",
		},
		// 1Password stores tags as typed and matches them ignoring case.
		testutil.OpItem{
			Age:       testutil.AgePQ(t),
			VaultID:   "v1",
			VaultName: "Private",
			ItemID:    "up",
			Title:     "up",
			Tag:       "AGE/PQ",
		},
	)
	return dir, id
}

func TestOpListAgeKeys(t *testing.T) {
	dir, _ := ageVault(t)
	const base = "item list --categories Password --tags age/pq --format json"
	tests := []struct {
		name     string
		opts     onepassword.OpOptions
		want     []onepassword.Item
		wantCall string
	}{
		{"all vaults", onepassword.OpOptions{}, []onepassword.Item{
			{Kind: onepassword.KindAgePQ, ID: "pq", Title: "pq", VaultID: "v1", VaultName: "Private"},
			{Kind: onepassword.KindAgePQ, ID: "pq2", Title: "pq2", VaultID: "v2", VaultName: "Work"},
			{Kind: onepassword.KindAgePQ, ID: "up", Title: "up", VaultID: "v1", VaultName: "Private"},
		}, base},
		{"vault scope", onepassword.OpOptions{Vault: "Work"}, []onepassword.Item{
			{Kind: onepassword.KindAgePQ, ID: "pq2", Title: "pq2", VaultID: "v2", VaultName: "Work"},
		}, base + " --vault Work"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logPath := setup(t, dir)
			items, err := newClient(tt.opts).ListAgeKeys(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(items, tt.want) {
				t.Fatalf("items = %+v, want %+v", items, tt.want)
			}
			if got := calls(t, logPath); !slices.Equal(got, []string{tt.wantCall}) {
				t.Fatalf("calls = %q, want %q", got, tt.wantCall)
			}
		})
	}
}

func TestOpResolveAgeItem(t *testing.T) {
	dir, _ := ageVault(t)
	setup(t, dir)
	for _, id := range []string{"pq", "up"} { // "up" is tagged AGE/PQ
		it, err := newClient(onepassword.OpOptions{}).ResolveItem(t.Context(), "Private", id)
		if err != nil {
			t.Fatal(err)
		}
		want := onepassword.Item{Kind: onepassword.KindAgePQ, ID: id, Title: id, VaultID: "v1", VaultName: "Private"}
		if it != want {
			t.Fatalf("resolve = %+v, want %+v", it, want)
		}
	}
}

func TestOpAgeFields(t *testing.T) {
	dir, id := ageVault(t)
	logPath := setup(t, dir)
	c := newClient(onepassword.OpOptions{})
	rec, err := c.AgeRecipient(t.Context(), "v1", "pq")
	if err != nil {
		t.Fatal(err)
	}
	if string(rec) != id.Recipient().String() {
		t.Fatalf("recipient = %q, want %q", rec, id.Recipient())
	}
	secret, err := c.AgeSecretKey(t.Context(), "v1", "pq")
	if err != nil {
		t.Fatal(err)
	}
	if string(secret) != id.String() {
		t.Fatal("secret differs from fixture (or is not trimmed)")
	}
	want := []string{"read op://v1/pq/recipient", "read op://v1/pq/password"}
	if got := calls(t, logPath); !slices.Equal(got, want) {
		t.Fatalf("calls = %q, want %q", got, want)
	}
	if _, err := c.AgeSecretKey(t.Context(), "v1", "missing"); !errors.Is(err, onepassword.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	for _, f := range []func(context.Context, string, string) ([]byte, error){c.AgeRecipient, c.AgeSecretKey} {
		if _, err := f(t.Context(), "../x", "y"); err == nil {
			t.Fatal("invalid ID accepted")
		}
	}
	if got := calls(t, logPath); len(got) != 3 {
		t.Fatalf("calls = %q, want no op call for invalid IDs", got)
	}
}
