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
	"testing"
	"time"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/crypto"
	"github.com/tassok-wasi/pkit/internal/service"
)

func TestSessionAutoLockIfIdle(t *testing.T) {
	dek, err := crypto.GetActiveDEK()
	if err != nil {
		t.Fatalf("GetActiveDEK: %v", err)
	}
	t.Cleanup(func() { _ = crypto.SetActiveDEK(dek) })
	if _, err := testSvc.SetSetting(testCtx, service.SettingAutoLockMinutes, "1"); err != nil {
		t.Fatalf("SetSetting auto-lock: %v", err)
	}
	t.Cleanup(func() { _, _ = testSvc.SetSetting(testCtx, service.SettingAutoLockMinutes, "15") })
	if err := crypto.SetActiveDEK(dek); err != nil {
		t.Fatalf("SetActiveDEK: %v", err)
	}
	state := &sessionState{
		ctx:               testCtx,
		svc:               testSvc,
		p:                 ui.New(&bytes.Buffer{}),
		seenNotifications: make(map[string]bool),
	}
	state.touchActivity()
	if autoLockSessionIfIdle(testCtx, testSvc, state) {
		t.Fatal("auto-lock triggered while active")
	}
	state.lastActivityNano.Store(time.Now().Add(-2 * time.Minute).UnixNano())
	if !autoLockSessionIfIdle(testCtx, testSvc, state) {
		t.Fatal("expected auto-lock after idle timeout")
	}
	if testSvc.IsKeystoreUnlocked() {
		t.Fatal("keystore should be locked after idle timeout")
	}
	if !state.autoLockNotice.Load() {
		t.Fatal("expected auto-lock notice flag")
	}
}
