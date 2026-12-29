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

package service

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/tassok-wasi/pkit/internal/crypto"
	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/testutil"
)

func TestKeystoreEnvelopeLifecycle(t *testing.T) {
	db, err := testutil.InitializeTestDB(fmt.Sprintf("keystore-test-%d", time.Now().UnixNano()), store.Schema)
	if err != nil {
		t.Fatalf("InitializeTestDB: %v", err)
	}
	defer db.Close()

	svc := New(db, sqlc.New(db))
	ctx := context.Background()

	previous, _ := crypto.GetActiveDEK()
	defer func() {
		if len(previous) == crypto.DEKSize {
			_ = crypto.SetActiveDEK(previous)
		} else {
			crypto.ClearActiveDEK()
		}
	}()
	crypto.ClearActiveDEK()

	initialized, err := svc.IsKeystoreInitialized(ctx)
	if err != nil || initialized {
		t.Fatalf("fresh keystore initialized=%v err=%v, want false/nil", initialized, err)
	}
	if _, err := svc.GenerateKey(ctx, GenerateKeyRequest{Name: "locked-key", KeyType: "ed25519"}); err == nil {
		t.Fatal("expected key generation to fail while keystore is locked")
	}

	if err := svc.InitializeKeystore(ctx, "old-password"); err != nil {
		t.Fatalf("InitializeKeystore: %v", err)
	}
	if err := svc.InitializeKeystore(ctx, "old-password"); !pkgerr.IsKind(err, pkgerr.KindConflict) {
		t.Fatalf("second InitializeKeystore kind error = %v", err)
	}

	firstDEK, err := crypto.GetActiveDEK()
	if err != nil {
		t.Fatalf("GetActiveDEK after init: %v", err)
	}
	wrappedBeforeSetting, err := svc.q.GetSetting(ctx, WrappedDEKSettingKey)
	if err != nil {
		t.Fatalf("get wrapped DEK setting: %v", err)
	}
	wrappedBefore := wrappedBeforeSetting.Value
	if _, err := crypto.UnwrapDEK(wrappedBefore, "wrong-password"); err == nil {
		t.Fatal("wrapped DEK should not unwrap with wrong password")
	}

	svc.LockKeystore()
	if _, err := crypto.GetActiveDEK(); err == nil {
		t.Fatal("expected active DEK to be cleared after lock")
	}
	if err := svc.UnlockKeystore(ctx, "wrong-password"); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("UnlockKeystore wrong password kind error = %v", err)
	}
	if err := svc.UnlockKeystore(ctx, "old-password"); err != nil {
		t.Fatalf("UnlockKeystore: %v", err)
	}
	unlockedDEK, err := crypto.GetActiveDEK()
	if err != nil || !bytes.Equal(unlockedDEK, firstDEK) {
		t.Fatalf("unlocked DEK mismatch: err=%v", err)
	}

	// Generate data encrypted with the DEK before changing the password.
	key, err := svc.GenerateKey(ctx, GenerateKeyRequest{Name: "keystore-key-" + t.Name(), KeyType: "ed25519"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, _, err := crypto.ParseKeys([]byte(key.PrivateKeyPem), []byte(key.PublicKeyPem)); err != nil {
		t.Fatalf("ParseKeys before password change: %v", err)
	}

	if err := svc.ChangeKeystorePassword(ctx, "wrong-password", "new-password"); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("ChangeKeystorePassword wrong current kind error = %v", err)
	}
	if err := svc.ChangeKeystorePassword(ctx, "old-password", "new-password"); err != nil {
		t.Fatalf("ChangeKeystorePassword: %v", err)
	}
	wrappedAfterSetting, err := svc.q.GetSetting(ctx, WrappedDEKSettingKey)
	if err != nil {
		t.Fatalf("get wrapped DEK setting after change: %v", err)
	}
	wrappedAfter := wrappedAfterSetting.Value
	if wrappedAfter == wrappedBefore {
		t.Fatal("wrapped DEK envelope did not change after password change")
	}

	svc.LockKeystore()
	if err := svc.UnlockKeystore(ctx, "old-password"); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("UnlockKeystore old password kind error = %v", err)
	}
	if err := svc.UnlockKeystore(ctx, "new-password"); err != nil {
		t.Fatalf("UnlockKeystore new password: %v", err)
	}
	afterChangeDEK, err := crypto.GetActiveDEK()
	if err != nil || !bytes.Equal(afterChangeDEK, firstDEK) {
		t.Fatalf("DEK changed after rewrap: err=%v", err)
	}
	// Existing ciphertext still decrypts because the DEK itself was not changed.
	if _, _, err := crypto.ParseKeys([]byte(key.PrivateKeyPem), []byte(key.PublicKeyPem)); err != nil {
		t.Fatalf("ParseKeys after password change: %v", err)
	}
}
