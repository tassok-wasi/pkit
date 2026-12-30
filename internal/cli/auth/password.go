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

package auth

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"golang.org/x/term"
)

// PasswordEnvVar supplies the current or new keystore password non-interactively.
const PasswordEnvVar = "PKIT_PASSWORD"

// NewPasswordEnvVar supplies the replacement password for non-interactive
// password changes.
const NewPasswordEnvVar = "PKIT_NEW_PASSWORD"

var (
	promptReaderMu sync.RWMutex
	promptReader   *bufio.Reader
)

// UseReader routes non-terminal password prompts through the supplied shared
// reader until the returned restore function is called. This lets session mode
// share one input buffer between command lines and password prompts.
func UseReader(reader *bufio.Reader) func() {
	promptReaderMu.Lock()
	previous := promptReader
	promptReader = reader
	promptReaderMu.Unlock()
	return func() {
		promptReaderMu.Lock()
		promptReader = previous
		promptReaderMu.Unlock()
	}
}

// ReadPassword returns PKIT_PASSWORD when set, otherwise prompts for a password.
func ReadPassword(prompt string) (string, error) {
	if password := os.Getenv(PasswordEnvVar); password != "" {
		return password, nil
	}
	return PromptPassword(prompt)
}

// ReadNewPassword reads a new password, using PKIT_PASSWORD when set, otherwise
// requiring confirmation in interactive mode.
func ReadNewPassword() (string, error) {
	if password := os.Getenv(PasswordEnvVar); password != "" {
		return password, nil
	}
	password, err := PromptPassword("Enter new keystore password: ")
	if err != nil {
		return "", err
	}
	confirm, err := PromptPassword("Confirm keystore password: ")
	if err != nil {
		return "", err
	}
	if password != confirm {
		return "", errors.New("passwords do not match")
	}
	if password == "" {
		return "", errors.New("password cannot be empty")
	}
	return password, nil
}

// ReadPasswordChange reads the current and replacement passwords for a keystore
// password change. Non-interactive callers can set PKIT_PASSWORD and
// PKIT_NEW_PASSWORD.
func ReadPasswordChange() (oldPassword, newPassword string, err error) {
	oldPassword = os.Getenv(PasswordEnvVar)
	if oldPassword == "" {
		oldPassword, err = PromptPassword("Enter current keystore password: ")
		if err != nil {
			return "", "", err
		}
	}
	newPassword = os.Getenv(NewPasswordEnvVar)
	if newPassword == "" {
		newPassword, err = PromptPassword("Enter new keystore password: ")
		if err != nil {
			return "", "", err
		}
		confirm, confirmErr := PromptPassword("Confirm new keystore password: ")
		if confirmErr != nil {
			return "", "", confirmErr
		}
		if newPassword != confirm {
			return "", "", errors.New("passwords do not match")
		}
	}
	if newPassword == "" {
		return "", "", errors.New("new password cannot be empty")
	}
	return oldPassword, newPassword, nil
}

// PromptPassword reads a password from the terminal without echo, falling back
// to reading a line from the shared session reader or, when no shared reader
// is configured, directly from stdin without buffering ahead.
func writePrompt(prompt string) {
	p := ui.New(os.Stderr)
	fmt.Fprint(os.Stderr, p.StyleText(prompt, ui.Accent))
}

func PromptPassword(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		writePrompt(prompt)
		password, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(password), nil
	}

	writePrompt(prompt)
	promptReaderMu.RLock()
	reader := promptReader
	promptReaderMu.RUnlock()
	if reader != nil {
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	return readLineUnbuffered(os.Stdin)
}

func readLineUnbuffered(r *os.File) (string, error) {
	var line []byte
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n > 0 {
			if b[0] == '\n' {
				break
			}
			line = append(line, b[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return "", err
		}
	}
	return strings.TrimRight(string(line), "\r"), nil
}
