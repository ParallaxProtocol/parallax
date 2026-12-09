// Copyright 2025-2026 The Parallax Protocol Authors
// This file is part of parallax.
//
// parallax is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// parallax is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with parallax. If not, see <http://www.gnu.org/licenses/>.

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ParallaxProtocol/parallax/v2/wallet/keystore"
)

// TestChangePassword checks that changepassword leaves a key file that opens
// with the new password, holds the same key, and that no temporary file is
// left next to it.
func TestChangePassword(t *testing.T) {
	tmpdir := t.TempDir()
	keyfile := filepath.Join(tmpdir, "the-keyfile")
	oldPass := filepath.Join(tmpdir, "old")
	newPass := filepath.Join(tmpdir, "new")
	if err := os.WriteFile(oldPass, []byte("foobar\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newPass, []byte("barfoo\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	generate := runParallaxWallet(t, "generate", "--lightkdf", "--passwordfile", oldPass, keyfile)
	_, matches := generate.ExpectRegexp(`Address: (0x[0-9a-fA-F]{40})\n`)
	address := matches[1]
	generate.ExpectExit()

	change := runParallaxWallet(t, "changepassword", "--lightkdf", "--passwordfile", oldPass, "--newpasswordfile", newPass, keyfile)
	change.ExpectRegexp(`Please provide a new password\n`)
	change.ExpectExit()

	keyjson, err := os.ReadFile(keyfile)
	if err != nil {
		t.Fatal(err)
	}
	key, err := keystore.DecryptKey(keyjson, "barfoo")
	if err != nil {
		t.Fatalf("key file does not open with the new password: %v", err)
	}
	if !strings.EqualFold(key.Address.Hex(), address) {
		t.Fatalf("key file holds %s, want %s", key.Address.Hex(), address)
	}
	if _, err := keystore.DecryptKey(keyjson, "foobar"); err == nil {
		t.Fatal("key file still opens with the old password")
	}
	entries, err := os.ReadDir(tmpdir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("temporary file %s left behind", e.Name())
		}
	}
}
