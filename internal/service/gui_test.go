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
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/tassok-wasi/pkit/internal/crypto"
	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
)

func TestGUIServiceHidesRawMethodsAndForwardsDTOs(t *testing.T) {
	guiType := reflect.TypeOf(&GUIService{})
	for _, hidden := range []string{
		"GetKey", "GetParsedKey", "GetCertificate", "GetCSR", "GetCRL",
		"GetParsedCertificate", "GetParsedCSR", "GetParsedCRL", "GetParsedKey",
		"ListSettings", "ListAuditEvents", "GetCertificateTemplate",
		"ListCertificateTemplates", "SetSetting", "IssueCertificate",
		"RotateCertificate", "SignCSR", "GenerateKey", "GenerateCSR", "GenerateCRL",
	} {
		if _, ok := guiType.MethodByName(hidden); ok {
			t.Fatalf("GUIService unexpectedly exposes raw method %s", hidden)
		}
	}
	// Ensure no exported method returns sqlc or raw PEM-bearing model types.
	sqlcType := reflect.TypeOf(sqlc.Key{})
	for i := 0; i < guiType.NumMethod(); i++ {
		method := guiType.Method(i)
		for out := 0; out < method.Type.NumOut(); out++ {
			outType := method.Type.Out(out)
			if outType == sqlcType {
				t.Fatalf("GUIService method %s returns raw sqlc model", method.Name)
			}
		}
	}

	svc, ctx := newIsolatedService(t, "gui-service")
	gui := NewGUIService(svc)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	detail, err := gui.GenerateKeyDetail(ctx, GenerateKeyRequest{KeyType: "ed25519", Name: "gui-key-" + suffix})
	if err != nil {
		t.Fatalf("GenerateKeyDetail via GUIService: %v", err)
	}
	got, err := gui.GetKeyDetail(ctx, detail.ID)
	if err != nil || got.ID != detail.ID || !got.HasPrivateKey {
		t.Fatalf("GetKeyDetail via GUIService = %+v, err=%v", got, err)
	}
}

func TestGUIServiceIdleAutoLock(t *testing.T) {
	svc, _ := newIsolatedService(t, "gui-auto-lock")
	gui := NewGUIService(svc)
	previous, err := crypto.GetActiveDEK()
	if err != nil {
		t.Fatalf("GetActiveDEK: %v", err)
	}
	defer func() { _ = crypto.SetActiveDEK(previous) }()

	if !gui.IsKeystoreUnlocked() {
		t.Fatal("keystore should start unlocked in test")
	}
	gui.lastActivity = time.Now().Add(-2 * time.Minute)
	gui.TouchActivity()
	if gui.checkAutoLock(1) {
		t.Fatal("recent activity should prevent auto-lock")
	}
	if !gui.IsKeystoreUnlocked() {
		t.Fatal("keystore should remain unlocked after activity")
	}

	gui.lastActivity = time.Now().Add(-2 * time.Minute)
	if gui.checkAutoLock(0) {
		t.Fatal("auto-lock with 0 minutes must be disabled")
	}
	if !gui.IsKeystoreUnlocked() {
		t.Fatal("keystore should remain unlocked when auto-lock is disabled")
	}

	gui.lastActivity = time.Now().Add(-2 * time.Minute)
	if !gui.checkAutoLock(1) {
		t.Fatal("idle keystore should auto-lock")
	}
	if gui.IsKeystoreUnlocked() {
		t.Fatal("keystore should be locked after auto-lock")
	}
	if gui.checkAutoLock(1) {
		t.Fatal("already locked keystore must not auto-lock again")
	}
}

func TestInitializeKeystoreRaceDoesNotOverwriteWrappedDEK(t *testing.T) {
	svc, _ := newIsolatedService(t, "keystore-init-race")

	type result struct{ err error }
	results := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func() {
			results <- result{err: svc.InitializeKeystore(context.Background(), "race-password")}
		}()
	}
	var successes, conflicts int
	for i := 0; i < 2; i++ {
		r := <-results
		if r.err == nil {
			successes++
		} else if pkgerr.IsKind(r.err, pkgerr.KindConflict) {
			conflicts++
		} else {
			t.Fatalf("unexpected InitializeKeystore race error: %v", r.err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("race results successes=%d conflicts=%d, want 1/1", successes, conflicts)
	}
}
