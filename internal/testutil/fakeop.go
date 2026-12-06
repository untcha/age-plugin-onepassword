package testutil

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"filippo.io/age"

	"github.com/untcha/age-plugin-onepassword/internal/onepassword"
)

// FakeOpPackage is the import path of the fake op binary.
const FakeOpPackage = "github.com/untcha/age-plugin-onepassword/internal/onepassword/fakeop"

// OpItem is one SSH Key item, or with Age set one age/pq Password item, in a
// fake op fixture directory.
type OpItem struct {
	Key         Key
	Age         *age.HybridIdentity // set: age/pq Password item; Key and Fingerprint are ignored
	VaultID     string
	VaultName   string
	ItemID      string
	Title       string
	Fingerprint string // empty: derived from Key
	Tag         string // Age items only; empty: onepassword.AgeKeyTag
}

// WriteFakeOpDir writes items.json and key files for fakeop and returns the directory.
func WriteFakeOpDir(t testing.TB, items ...OpItem) string {
	t.Helper()
	dir := t.TempDir()
	list := make([]map[string]any, 0, len(items))
	for _, it := range items {
		keyDir := filepath.Join(dir, "keys", it.VaultID, it.ItemID)
		if err := os.MkdirAll(keyDir, 0o750); err != nil {
			t.Fatal(err)
		}
		entry := map[string]any{
			"id":    it.ItemID,
			"title": it.Title,
			"vault": map[string]string{"id": it.VaultID, "name": it.VaultName},
		}
		if it.Age != nil {
			entry["category"] = "PASSWORD"
			tag := it.Tag
			if tag == "" {
				tag = onepassword.AgeKeyTag
			}
			entry["tags"] = []string{tag}
			writeFile(t, filepath.Join(keyDir, "password"), []byte(it.Age.String()))
			writeFile(t, filepath.Join(keyDir, "recipient"), []byte(it.Age.Recipient().String()))
			list = append(list, entry)
			continue
		}
		fp := it.Fingerprint
		if fp == "" {
			fp = it.Key.Fingerprint()
		}
		entry["category"] = "SSH_KEY"
		entry["additional_information"] = fp
		writeFile(t, filepath.Join(keyDir, "private"), it.Key.PrivatePEM)
		writeFile(t, filepath.Join(keyDir, "public"), []byte(it.Key.AuthorizedKey))
		list = append(list, entry)
	}
	b, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "items.json"), b)
	return dir
}

// Build compiles the Go package pkg into dir/name and returns the binary path.
func Build(dir, name, pkg string) (string, error) {
	out := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-o", out, pkg) //nolint:gosec // G204: test helper building known packages.
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("go build %s: %w\n%s", pkg, err, b)
	}
	return out, nil
}

// BuildFakeOp compiles fakeop into dir/op.
func BuildFakeOp(dir string) (string, error) {
	return Build(dir, "op", FakeOpPackage)
}

func writeFile(t testing.TB, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}
