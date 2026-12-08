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

	// Two pins from different vaults, Private first; the file is encrypted to both keys.
	sshPrivate, sshWork := testutil.Ed25519(t), testutil.Ed25519(t)
	pqPrivate, pqWork := testutil.AgePQ(t), testutil.AgePQ(t)
	const listSSH = "item list --categories SSH Key --format json"
	for _, tc := range []struct {
		name                  string
		private, work         testutil.OpItem
		recipients            []string
		readPrivate, readWork string
		fallThrough           []string // op calls when the Private item is missing
	}{
		{
			name:        "pq",
			private:     testutil.OpItem{Age: pqPrivate, VaultID: "v1", VaultName: "Private", ItemID: "pqp", Title: "pqp"},
			work:        testutil.OpItem{Age: pqWork, VaultID: "v2", VaultName: "Work", ItemID: "pqw", Title: "pqw"},
			recipients:  []string{pqPrivate.Recipient().String(), pqWork.Recipient().String()},
			readPrivate: "read op://v1/pqp/password",
			readWork:    "read op://v2/pqw/password",
			fallThrough: []string{"read op://v1/pqp/password", "read op://v2/pqw/password"},
		},
		{
			name:        "ssh",
			private:     testutil.OpItem{Key: sshPrivate, VaultID: "v1", VaultName: "Private", ItemID: "sshp", Title: "sshp"},
			work:        testutil.OpItem{Key: sshWork, VaultID: "v2", VaultName: "Work", ItemID: "sshw", Title: "sshw"},
			recipients:  []string{sshPrivate.AuthorizedKey, sshWork.AuthorizedKey},
			readPrivate: "read op://v1/sshp/private key?ssh-format=openssh",
			readWork:    "read op://v2/sshw/private key?ssh-format=openssh",
			// A missing SSH pin first searches by fingerprint, then gives up.
			fallThrough: []string{
				"read op://v1/sshp/private key?ssh-format=openssh", listSSH,
				"read op://v2/sshw/private key?ssh-format=openssh",
			},
		},
	} {
		t.Run("two "+tc.name+" pins in different vaults", func(t *testing.T) {
			both := slices.Concat(env, []string{"FAKEOP_DIR=" + testutil.WriteFakeOpDir(t, tc.private, tc.work)})
			workOnly := slices.Concat(env, []string{"FAKEOP_DIR=" + testutil.WriteFakeOpDir(t, tc.work)})

			idFile := filepath.Join(t.TempDir(), "two.id")
			mustRun(t, both, "", plugin, "identity",
				"--key", "op://Private/"+tc.private.Title, "--key", "op://Work/"+tc.work.Title, "-o", idFile)
			args := []string{}
			for _, r := range tc.recipients {
				args = append(args, "-r", r)
			}
			ct := mustRun(t, both, plaintext, age, args...)

			t.Run("first pin decrypts", func(t *testing.T) {
				resetLog(t, logPath)
				if got := mustRun(t, both, ct, age, "-d", "-i", idFile); got != plaintext {
					t.Fatalf("plaintext = %q", got)
				}
				if got := readLog(t, logPath); !slices.Equal(got, []string{tc.readPrivate}) {
					t.Fatalf("op calls = %q, want only %q", got, tc.readPrivate)
				}
			})

			t.Run("missing first item falls through to second pin", func(t *testing.T) {
				resetLog(t, logPath)
				if got := mustRun(t, workOnly, ct, age, "-d", "-i", idFile); got != plaintext {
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
				if got := readLog(t, logPath); !slices.Equal(got, []string{tc.readPrivate}) {
					t.Fatalf("op calls = %q, want only %q (no fall-through on a hard error)", got, tc.readPrivate)
				}
			})
		})
	}

	t.Run("ssh and pq pins in different vaults", func(t *testing.T) {
		sshItem := testutil.OpItem{Key: sshPrivate, VaultID: "v1", VaultName: "Private", ItemID: "sshp", Title: "sshp"}
		pqItem := testutil.OpItem{Age: pqWork, VaultID: "v2", VaultName: "Work", ItemID: "pqw", Title: "pqw"}
		both := slices.Concat(env, []string{"FAKEOP_DIR=" + testutil.WriteFakeOpDir(t, sshItem, pqItem)})
		pqOnly := slices.Concat(env, []string{"FAKEOP_DIR=" + testutil.WriteFakeOpDir(t, pqItem)})

		idFile := filepath.Join(t.TempDir(), "mixed.id")
		mustRun(t, both, "", plugin, "identity", "--key", "op://Private/sshp", "--key", "op://Work/pqw", "-o", idFile)
		sshCT := mustRun(t, both, plaintext, age, "-r", sshPrivate.AuthorizedKey)
		pqCT := mustRun(t, both, plaintext, age, "-r", pqWork.Recipient().String())
		const readSSH, readPQWork = "read op://v1/sshp/private key?ssh-format=openssh", "read op://v2/pqw/password"

		for _, c := range []struct {
			name, ct string
			env      []string
			want     []string
		}{
			{"ssh file reads only the ssh pin", sshCT, both, []string{readSSH}},
			{"pq file reads only the pq pin", pqCT, both, []string{readPQWork}},
			// An SSH pin never touches its vault for a file without SSH stanzas.
			{"pq file without the ssh vault", pqCT, pqOnly, []string{readPQWork}},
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
