// Copyright 2026 Tassok Imam Wasi

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"

	"github.com/tassok-wasi/pkit/internal/crypto"
	"github.com/tassok-wasi/pkit/internal/service"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/testutil"
)

var (
	testCtx context.Context
	testDB  *sql.DB
	testSvc *service.Service
)

func TestMain(m *testing.M) {
	dek, err := crypto.GenerateDEK()
	if err != nil {
		panic(err)
	}
	if err := crypto.SetActiveDEK(dek); err != nil {
		panic(err)
	}
	testDB, err = testutil.InitializeTestDB("cli-session-test", store.Schema)
	if err != nil {
		panic(err)
	}
	testCtx = context.Background()
	testSvc = service.New(testDB, sqlc.New(testDB))
	code := m.Run()
	_ = testDB.Close()
	os.Exit(code)
}

func TestRunSessionUnlockWithPipedInput(t *testing.T) {
	initialized, err := testSvc.IsKeystoreInitialized(testCtx)
	if err != nil {
		t.Fatalf("IsKeystoreInitialized: %v", err)
	}
	if !initialized {
		if err := testSvc.InitializeKeystore(testCtx, "session-pass"); err != nil {
			t.Fatalf("InitializeKeystore: %v", err)
		}
	}
	testSvc.LockKeystore()

	input := "unlock\nsession-pass\nkey generate --type ed25519 --name piped-session-key\nexit\n"
	var out bytes.Buffer
	if err := RunSession(testCtx, testSvc, strings.NewReader(input), &out); err != nil {
		t.Fatalf("RunSession: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "Keystore unlocked.") {
		t.Fatalf("expected unlock confirmation, got:\n%s", text)
	}
	if strings.Contains(text, "error:") {
		t.Fatalf("unexpected session error:\n%s", text)
	}
	keys, err := testSvc.QueryKeys(testCtx, service.ListKeysRequest{})
	if err != nil {
		t.Fatalf("QueryKeys: %v", err)
	}
	found := false
	for _, k := range keys.Items {
		if k.Name == "piped-session-key" {
			found = true
		}
	}
	if !found {
		t.Fatal("piped session command did not run after unlock")
	}
}

func TestSplitArgs(t *testing.T) {
	got, err := splitArgs(`cert gen leaf --cn "example.test" --dns 'a.example.test' --issuer-id abc\ def`)
	if err != nil {
		t.Fatalf("splitArgs: %v", err)
	}
	want := []string{"cert", "gen", "leaf", "--cn", "example.test", "--dns", "a.example.test", "--issuer-id", "abc def"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("splitArgs = %#v, want %#v", got, want)
	}
	for _, bad := range []string{`--cn "unterminated`, `--cn trailing\`} {
		if _, err := splitArgs(bad); err == nil {
			t.Fatalf("splitArgs(%q) expected error", bad)
		}
	}
}

func TestRunSessionHelpAndCommands(t *testing.T) {
	input := strings.Join([]string{
		"help",
		"help key",
		"key generate --type ed25519 --name session-key",
		"key list",
		"settings list",
		"template create --name session-template --type LEAF --validity-hours 24 --ku digital-signature --eku server-auth",
		"template list",
		"audit list --limit 5",
		"exit",
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := RunSession(testCtx, testSvc, strings.NewReader(input), &out); err != nil {
		t.Fatalf("RunSession: %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"Start an interactive session",
		"key status <id> <status>",
		"pkit> ",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("session output missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "error: expected one of") {
		t.Fatalf("help command produced a parse error:\n%s", text)
	}
	keys, err := testSvc.QueryKeys(testCtx, service.ListKeysRequest{})
	if err != nil {
		t.Fatalf("QueryKeys: %v", err)
	}
	foundKey := false
	for _, k := range keys.Items {
		if k.Name == "session-key" {
			foundKey = true
		}
	}
	if !foundKey {
		t.Fatal("session command did not create key")
	}
	templates, err := testSvc.ListCertificateTemplateDetails(testCtx)
	if err != nil {
		t.Fatalf("ListCertificateTemplateDetails: %v", err)
	}
	foundTemplate := false
	for _, tpl := range templates {
		if tpl.Name == "session-template" {
			foundTemplate = true
		}
	}
	if !foundTemplate {
		t.Fatal("session command did not create template")
	}
}
