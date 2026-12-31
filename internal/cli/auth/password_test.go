// Copyright 2026 Tassok Imam Wasi
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package auth

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadPasswordFromEnv(t *testing.T) {
	t.Setenv(PasswordEnvVar, "env-secret")
	got, err := ReadPassword("ignored: ")
	if err != nil || got != "env-secret" {
		t.Fatalf("ReadPassword = %q, %v", got, err)
	}
}

func TestReadPasswordFromSharedReader(t *testing.T) {
	t.Setenv(PasswordEnvVar, "")
	restore := UseReader(bufio.NewReader(strings.NewReader("line-secret\r\n")))
	defer restore()
	got, err := ReadPassword("prompt: ")
	if err != nil || got != "line-secret" {
		t.Fatalf("ReadPassword = %q, %v", got, err)
	}

	restore()
	restore = UseReader(bufio.NewReader(strings.NewReader("")))
	defer restore()
	if got, err := PromptPassword("prompt: "); err != nil || got != "" {
		t.Fatalf("PromptPassword EOF = %q, %v", got, err)
	}
}

func TestReadNewPassword(t *testing.T) {
	t.Setenv(PasswordEnvVar, "env-new")
	got, err := ReadNewPassword()
	if err != nil || got != "env-new" {
		t.Fatalf("ReadNewPassword env = %q, %v", got, err)
	}

	t.Setenv(PasswordEnvVar, "")
	restore := UseReader(bufio.NewReader(strings.NewReader("first\nfirst\n")))
	defer restore()
	got, err = ReadNewPassword()
	if err != nil || got != "first" {
		t.Fatalf("ReadNewPassword prompt = %q, %v", got, err)
	}

	restore()
	restore = UseReader(bufio.NewReader(strings.NewReader("first\nsecond\n")))
	defer restore()
	if _, err := ReadNewPassword(); err == nil {
		t.Fatal("mismatched confirmation error = nil")
	}

	restore()
	restore = UseReader(bufio.NewReader(strings.NewReader("\n\n")))
	defer restore()
	if _, err := ReadNewPassword(); err == nil {
		t.Fatal("empty password error = nil")
	}
}

func TestReadPasswordChange(t *testing.T) {
	t.Setenv(PasswordEnvVar, "old-pass")
	t.Setenv(NewPasswordEnvVar, "new-pass")
	oldPw, newPw, err := ReadPasswordChange()
	if err != nil || oldPw != "old-pass" || newPw != "new-pass" {
		t.Fatalf("ReadPasswordChange env = %q, %q, %v", oldPw, newPw, err)
	}

	t.Setenv(PasswordEnvVar, "")
	t.Setenv(NewPasswordEnvVar, "")
	restore := UseReader(bufio.NewReader(strings.NewReader("old\nnew\nnew\n")))
	defer restore()
	oldPw, newPw, err = ReadPasswordChange()
	if err != nil || oldPw != "old" || newPw != "new" {
		t.Fatalf("ReadPasswordChange prompt = %q, %q, %v", oldPw, newPw, err)
	}

	restore()
	restore = UseReader(bufio.NewReader(strings.NewReader("old\nnew\nother\n")))
	defer restore()
	if _, _, err := ReadPasswordChange(); err == nil {
		t.Fatal("mismatched new password error = nil")
	}

	restore()
	restore = UseReader(bufio.NewReader(strings.NewReader("old\n\n\n")))
	defer restore()
	if _, _, err := ReadPasswordChange(); err == nil {
		t.Fatal("empty new password error = nil")
	}

	t.Setenv(PasswordEnvVar, "old-pass")
	t.Setenv(NewPasswordEnvVar, "")
	restore()
	restore = UseReader(bufio.NewReader(strings.NewReader("\n")))
	defer restore()
	if _, _, err := ReadPasswordChange(); err == nil {
		t.Fatal("empty confirmation new password error = nil")
	}
}

func TestReadLineUnbuffered(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.txt")
	if err := os.WriteFile(path, []byte("hello\r\nworld"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	line, err := readLineUnbuffered(f)
	if err != nil || line != "hello" {
		t.Fatalf("first line = %q, %v", line, err)
	}
	line, err = readLineUnbuffered(f)
	if err != nil || line != "world" {
		t.Fatalf("second line = %q, %v", line, err)
	}
}
