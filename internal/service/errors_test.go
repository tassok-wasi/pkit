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
	"crypto/x509/pkix"
	"fmt"
	"testing"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/testutil"
)

func TestServiceErrorKindMapping(t *testing.T) {
	svc := New(testDB, testQuerier)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	assertKind := func(name string, err error, want pkgerr.Kind) {
		t.Helper()
		kind, ok := pkgerr.KindOf(err)
		if !ok || kind != want {
			t.Fatalf("%s error kind = %q (ok=%v), want %q (err=%v)", name, kind, ok, want, err)
		}
	}

	// not_found
	_, err := svc.GetKey(testCtx, "missing-"+suffix)
	assertKind("GetKey missing", err, pkgerr.KindNotFound)
	_, err = svc.GetCertificate(testCtx, "missing-"+suffix)
	assertKind("GetCertificate missing", err, pkgerr.KindNotFound)
	_, err = svc.GetCSR(testCtx, "missing-"+suffix)
	assertKind("GetCSR missing", err, pkgerr.KindNotFound)
	_, err = svc.GetCRL(testCtx, "missing-"+suffix)
	assertKind("GetCRL missing", err, pkgerr.KindNotFound)

	// validation
	_, err = svc.GenerateKey(testCtx, GenerateKeyRequest{Name: " "})
	assertKind("GenerateKey empty name", err, pkgerr.KindValidation)
	_, err = svc.IssueCertificate(testCtx, IssueRequest{NotBefore: time.Now(), NotAfter: time.Now().Add(-time.Hour)})
	assertKind("IssueCertificate bad validity", err, pkgerr.KindValidation)
	assertKind("UnlockKeystore empty password", svc.UnlockKeystore(testCtx, ""), pkgerr.KindValidation)
	_, err = svc.SetSetting(testCtx, WrappedDEKSettingKey, "tampered")
	assertKind("SetSetting reserved", err, pkgerr.KindValidation)

	// conflict
	keyName := "error-kind-key-" + suffix
	key, err := svc.GenerateKey(testCtx, GenerateKeyRequest{KeyType: "ed25519", Name: keyName})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	_, err = svc.GenerateKey(testCtx, GenerateKeyRequest{KeyType: "ed25519", Name: keyName})
	assertKind("GenerateKey duplicate", err, pkgerr.KindConflict)

	// in_use
	cert, err := svc.IssueCertificate(testCtx, IssueRequest{
		Type:      pki.TypeRootCA,
		Subject:   pkix.Name{CommonName: "Error Kind Root " + suffix},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyID:     key.ID,
		KeyUsages: []string{"cert-sign", "crl-sign"},
	})
	if err != nil {
		t.Fatalf("IssueCertificate: %v", err)
	}
	assertKind("DeleteKey in use", svc.DeleteKey(testCtx, key.ID), pkgerr.KindInUse)

	// unsupported
	_, err = svc.RenderCertificate(testCtx, ExportRequest{ID: cert.ID, Format: "jpeg"})
	assertKind("RenderCertificate unsupported format", err, pkgerr.KindUnsupported)
	_, _, err = svc.RenderKey(testCtx, ExportKeyRequest{ID: key.ID, Format: "jpeg"})
	assertKind("RenderKey unsupported format", err, pkgerr.KindUnsupported)

	// internal (closed database)
	closedDB, err := testutil.InitializeTestDB(fmt.Sprintf("closed-db-%s", suffix), store.Schema)
	if err != nil {
		t.Fatalf("InitializeTestDB: %v", err)
	}
	closedSvc := New(closedDB, sqlc.New(closedDB))
	if err := closedDB.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}
	_, err = closedSvc.GetSetting(context.Background(), "unknown.raw")
	assertKind("GetSetting closed DB", err, pkgerr.KindInternal)
}

func TestErrorHelpersPreserveKinds(t *testing.T) {
	notFound := pkgerr.NotFound("thing")
	if got, ok := pkgerr.KindOf(dbError("entity", notFound)); !ok || got != pkgerr.KindNotFound {
		t.Fatalf("dbError downgraded typed error to %q (ok=%v)", got, ok)
	}
	conflict := pkgerr.Conflict("duplicate")
	if got, ok := pkgerr.KindOf(wrapError(conflict, "operation failed")); !ok || got != pkgerr.KindConflict {
		t.Fatalf("wrapError downgraded typed error to %q (ok=%v)", got, ok)
	}
	untyped := fmt.Errorf("raw failure")
	if got, ok := pkgerr.KindOf(wrapError(untyped, "operation failed")); !ok || got != pkgerr.KindInternal {
		t.Fatalf("wrapError untyped error kind = %q (ok=%v), want internal", got, ok)
	}
}
