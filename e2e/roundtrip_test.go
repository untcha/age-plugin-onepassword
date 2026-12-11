//go:build integration

// Package e2e runs the plugin through the real age CLI with a fake op.
package e2e

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/untcha/age-plugin-onepassword/internal/testutil"
)

const module = "github.com/untcha/age-plugin-onepassword"

func TestIntegrationRoundTrip(t *testing.T) {
	bin := t.TempDir()
	build(t, bin, "age-plugin-onepassword", module+"/cmd/age-plugin-onepassword")
	build(t, bin, "age", "filippo.io/age/cmd/age")
	if _, err := testutil.BuildFakeOp(bin); err != nil {
		t.Fatal(err)
	}
	age := filepath.Join(bin, "age")

	target, other, absent := testutil.Ed25519(t), testutil.Ed25519(t), testutil.Ed25519(t)
	pq := testutil.AgePQ(t)
	fixtures := testutil.WriteFakeOpDir(t,
		testutil.OpItem{Key: other, VaultID: "v1", VaultName: "Private", ItemID: "other", Title: "other"},
		testutil.OpItem{Key: target, VaultID: "v1", VaultName: "Private", ItemID: "target", Title: "target"},
		testutil.OpItem{Age: pq, VaultID: "v1", VaultName: "Private", ItemID: "pq", Title: "pq"},
	)
	logPath := filepath.Join(t.TempDir(), "op.log")
	env := append(baseEnv(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"XDG_CONFIG_HOME="+t.TempDir(),
		"AGE_PLUGIN_ONEPASSWORD_OP="+filepath.Join(bin, "op"),
		"FAKEOP_DIR="+fixtures,
		"FAKEOP_LOG="+logPath,
	)
	const plaintext = "hello from 1Password\n"
	const readTarget = "read op://v1/target/private key?ssh-format=openssh"
	ciphertext := mustRun(t, env, plaintext, age, "-r", target.AuthorizedKey)

	t.Run("default identity", func(t *testing.T) {
		resetLog(t, logPath)
		if got := mustRun(t, env, ciphertext, age, "-d", "-j", "onepassword"); got != plaintext {
			t.Fatalf("plaintext = %q", got)
		}
		want := []string{"item list --categories SSH Key --format json", readTarget}
		if got := readLog(t, logPath); !slices.Equal(got, want) {
			t.Fatalf("op calls = %q, want %q", got, want)
		}
	})

	t.Run("pinned identity", func(t *testing.T) {
		idFile := filepath.Join(t.TempDir(), "pinned.id")
		mustRun(t, env, "", filepath.Join(bin, "age-plugin-onepassword"),
			"identity", "--key", "op://Private/target", "-o", idFile)
		resetLog(t, logPath)
		if got := mustRun(t, env, ciphertext, age, "-d", "-i", idFile); got != plaintext {
			t.Fatalf("plaintext = %q", got)
		}
		if got := readLog(t, logPath); !slices.Equal(got, []string{readTarget}) {
			t.Fatalf("op calls = %q, want only %q", got, readTarget)
		}
	})

	const readPQ = "read op://v1/pq/password"
	plugin := filepath.Join(bin, "age-plugin-onepassword")

	pqCiphertext, encErr := run(t, env, plaintext, age, "-r", pq.Recipient().String())
	if strings.Contains(encErr, "quantum") {
		t.Fatalf("encrypting to age1pq warned: %q", encErr)
	}

	t.Run("pq pinned identity", func(t *testing.T) {
		idFile := filepath.Join(t.TempDir(), "pq.id")
		mustRun(t, env, "", plugin, "identity", "--key", "op://Private/pq", "-o", idFile)
		resetLog(t, logPath)
		got, decErr := run(t, env, pqCiphertext, age, "-d", "-i", idFile)
		if got != plaintext {
			t.Fatalf("plaintext = %q", got)
		}
		t.Logf("age -d stderr (PQ warning check): %q", decErr)
		if got := readLog(t, logPath); !slices.Equal(got, []string{readPQ}) {
			t.Fatalf("op calls = %q, want only %q", got, readPQ)
		}
	})

	t.Run("mixed identity file", func(t *testing.T) {
		idFile := filepath.Join(t.TempDir(), "mixed.id")
		mustRun(
			t,
			env,
			"",
			plugin,
			"identity",
			"--key",
			"op://Private/target",
			"--key",
			"op://Private/pq",
			"-o",
			idFile,
		)
		resetLog(t, logPath)
		if got := mustRun(t, env, ciphertext, age, "-d", "-i", idFile); got != plaintext {
			t.Fatalf("plaintext = %q", got)
		}
		if got := readLog(t, logPath); !slices.Equal(got, []string{readTarget}) {
			t.Fatalf("op calls = %q, want only %q (no age secret read for an SSH file)", got, readTarget)
		}
		resetLog(t, logPath)
		if got := mustRun(t, env, pqCiphertext, age, "-d", "-i", idFile); got != plaintext {
			t.Fatalf("plaintext = %q", got)
		}
		if got := readLog(t, logPath); !slices.Equal(got, []string{readPQ}) {
			t.Fatalf("op calls = %q, want only %q (no SSH key read for a PQ file)", got, readPQ)
		}
	})

	// Two pins from different vaults, vault A first; the file is encrypted to both keys.
	sshA, sshB := testutil.Ed25519(t), testutil.Ed25519(t)
	pqA, pqB := testutil.AgePQ(t), testutil.AgePQ(t)
	const (
		readPQA, readPQB   = "read op://va/pqa/password", "read op://vb/pqb/password"
		readSSHA, readSSHB = "read op://va/ssha/private key?ssh-format=openssh",
			"read op://vb/sshb/private key?ssh-format=openssh"
		listSSH = "item list --categories SSH Key --format json"
	)
	for _, tc := range []struct {
		name        string
		a, b        testutil.OpItem
		encrypt     []string // age recipient flags
		readA       string
		fallThrough []string // op calls when the vault A item is missing
	}{
		{
			name:        "pq",
			a:           testutil.OpItem{Age: pqA, VaultID: "va", VaultName: "VaultA", ItemID: "pqa", Title: "pqa"},
			b:           testutil.OpItem{Age: pqB, VaultID: "vb", VaultName: "VaultB", ItemID: "pqb", Title: "pqb"},
			encrypt:     []string{"-r", pqA.Recipient().String(), "-r", pqB.Recipient().String()},
			readA:       readPQA,
			fallThrough: []string{readPQA, readPQB},
		},
		{
			name:    "ssh",
			a:       testutil.OpItem{Key: sshA, VaultID: "va", VaultName: "VaultA", ItemID: "ssha", Title: "ssha"},
			b:       testutil.OpItem{Key: sshB, VaultID: "vb", VaultName: "VaultB", ItemID: "sshb", Title: "sshb"},
			encrypt: []string{"-r", sshA.AuthorizedKey, "-r", sshB.AuthorizedKey},
			readA:   readSSHA,
			// A missing SSH pin first searches by fingerprint, then gives up.
			fallThrough: []string{readSSHA, listSSH, readSSHB},
		},
	} {
		t.Run("two "+tc.name+" pins in different vaults", func(t *testing.T) {
			both := slices.Concat(env, []string{"FAKEOP_DIR=" + testutil.WriteFakeOpDir(t, tc.a, tc.b)})
			onlyB := slices.Concat(env, []string{"FAKEOP_DIR=" + testutil.WriteFakeOpDir(t, tc.b)})

			idFile := filepath.Join(t.TempDir(), "two.id")
			mustRun(t, both, "", plugin, "identity",
				"--key", "op://VaultA/"+tc.a.Title, "--key", "op://VaultB/"+tc.b.Title, "-o", idFile)
			ct := mustRun(t, both, plaintext, age, tc.encrypt...)

			t.Run("first pin decrypts", func(t *testing.T) {
				resetLog(t, logPath)
				if got := mustRun(t, both, ct, age, "-d", "-i", idFile); got != plaintext {
					t.Fatalf("plaintext = %q", got)
				}
				if got := readLog(t, logPath); !slices.Equal(got, []string{tc.readA}) {
					t.Fatalf("op calls = %q, want only %q", got, tc.readA)
				}
			})

			t.Run("missing first item falls through to second pin", func(t *testing.T) {
				resetLog(t, logPath)
				if got := mustRun(t, onlyB, ct, age, "-d", "-i", idFile); got != plaintext {
					t.Fatalf("plaintext = %q", got)
				}
				if got := readLog(t, logPath); !slices.Equal(got, tc.fallThrough) {
					t.Fatalf("op calls = %q, want %q", got, tc.fallThrough)
				}
			})

			t.Run("other op error stops decryption", func(t *testing.T) {
				resetLog(t, logPath)
				cmd := exec.Command(age, "-d", "-i", idFile) //nolint:gosec // G204: test binary.
				cmd.Env = slices.Concat(both, []string{"FAKEOP_FAIL=You are not currently signed in."})
				cmd.Stdin = strings.NewReader(ct)
				if err := cmd.Run(); err == nil {
					t.Fatal("decrypt succeeded, want failure")
				}
				if got := readLog(t, logPath); !slices.Equal(got, []string{tc.readA}) {
					t.Fatalf("op calls = %q, want only %q (no fall-through on a hard error)", got, tc.readA)
				}
			})
		})
	}

	t.Run("ssh and pq pins in different vaults", func(t *testing.T) {
		sshItem := testutil.OpItem{Key: sshA, VaultID: "va", VaultName: "VaultA", ItemID: "ssha", Title: "ssha"}
		pqItem := testutil.OpItem{Age: pqB, VaultID: "vb", VaultName: "VaultB", ItemID: "pqb", Title: "pqb"}
		both := slices.Concat(env, []string{"FAKEOP_DIR=" + testutil.WriteFakeOpDir(t, sshItem, pqItem)})
		onlyB := slices.Concat(env, []string{"FAKEOP_DIR=" + testutil.WriteFakeOpDir(t, pqItem)})

		idFile := filepath.Join(t.TempDir(), "mixed.id")
		mustRun(t, both, "", plugin, "identity", "--key", "op://VaultA/ssha", "--key", "op://VaultB/pqb", "-o", idFile)
		sshCT := mustRun(t, both, plaintext, age, "-r", sshA.AuthorizedKey)
		pqCT := mustRun(t, both, plaintext, age, "-r", pqB.Recipient().String())

		for _, c := range []struct {
			name, ct string
			env      []string
			want     []string
		}{
			{"ssh file reads only the ssh pin", sshCT, both, []string{readSSHA}},
			{"pq file reads only the pq pin", pqCT, both, []string{readPQB}},
			// An SSH pin never touches its vault for a file without SSH stanzas.
			{"pq file without the ssh vault", pqCT, onlyB, []string{readPQB}},
		} {
			t.Run(c.name, func(t *testing.T) {
				resetLog(t, logPath)
				if got := mustRun(t, c.env, c.ct, age, "-d", "-i", idFile); got != plaintext {
					t.Fatalf("plaintext = %q", got)
				}
				if got := readLog(t, logPath); !slices.Equal(got, c.want) {
					t.Fatalf("op calls = %q, want %q", got, c.want)
				}
			})
		}
	})

	t.Run("plugin-mode setup error surfaces through age", func(t *testing.T) {
		// F1: a config error must reach age's own stderr without AGEDEBUG=plugin,
		// via the identity-v1 protocol, not just the plugin's own stderr (which
		// age discards unless AGEDEBUG=plugin).
		badEnv := append(baseEnv(),
			"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"XDG_CONFIG_HOME="+t.TempDir(),
			"AGE_PLUGIN_ONEPASSWORD_OP="+filepath.Join(bin, "op"),
			"AGE_PLUGIN_ONEPASSWORD_TIMEOUT=bogus",
			"FAKEOP_DIR="+fixtures,
			"FAKEOP_LOG="+logPath,
		)
		resetLog(t, logPath)
		cmd := exec.Command(age, "-d", "-j", "onepassword") //nolint:gosec // G204: test binary.
		var stderr bytes.Buffer
		cmd.Env, cmd.Stdin, cmd.Stderr = badEnv, strings.NewReader(ciphertext), &stderr
		if err := cmd.Run(); err == nil {
			t.Fatal("decrypt succeeded, want failure")
		}
		if !strings.Contains(stderr.String(), "invalid timeout") {
			t.Fatalf("age stderr = %q, want mention of the config error", stderr.String())
		}
	})

	t.Run("file for a key not in 1Password", func(t *testing.T) {
		foreign := mustRun(t, env, plaintext, age, "-r", absent.AuthorizedKey)
		resetLog(t, logPath)
		cmd := exec.Command(age, "-d", "-j", "onepassword") //nolint:gosec // G204: test binary.
		cmd.Env, cmd.Stdin = env, strings.NewReader(foreign)
		if err := cmd.Run(); err == nil {
			t.Fatal("decrypt succeeded, want failure")
		}
		for _, call := range readLog(t, logPath) {
			if strings.HasPrefix(call, "read ") {
				t.Fatalf("unexpected private key read: %q", call)
			}
		}
	})
}

func build(t *testing.T, dir, name, pkg string) {
	t.Helper()
	if _, err := testutil.Build(dir, name, pkg); err != nil {
		t.Fatal(err)
	}
}

// baseEnv drops variables the test controls, so user settings cannot leak in.
func baseEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "AGE_PLUGIN_ONEPASSWORD_") || strings.HasPrefix(kv, "FAKEOP_") ||
			strings.HasPrefix(kv, "PATH=") || strings.HasPrefix(kv, "XDG_CONFIG_HOME=") ||
			strings.HasPrefix(kv, "AGEDEBUG=") || strings.HasPrefix(kv, "AGE_PQC_") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

func mustRun(t *testing.T, env []string, stdin, name string, args ...string) string {
	t.Helper()
	stdout, _ := run(t, env, stdin, name, args...)
	return stdout
}

// run runs name and fails the test on a non-zero exit; it returns stdout and stderr.
func run(t *testing.T, env []string, stdin, name string, args ...string) (stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	cmd := exec.Command(name, args...) //nolint:gosec // G204: test binaries.
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, strings.NewReader(stdin), &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %.80v: %v\n%s", filepath.Base(name), args, err, errb.String())
	}
	return out.String(), errb.String()
}

func resetLog(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readLog(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: test log path.
	if err != nil {
		t.Fatal(err)
	}
	if s := strings.TrimSpace(string(b)); s != "" {
		return strings.Split(s, "\n")
	}
	return nil
}
