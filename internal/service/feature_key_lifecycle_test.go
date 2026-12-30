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
	"crypto/x509/pkix"
	"fmt"
	"testing"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/pki"
)

func TestKeyLifecycleMetadataAndStatusTransitions(t *testing.T) {
	svc, ctx := newIsolatedService(t, "key-lifecycle")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	detail, err := svc.GenerateKeyDetail(ctx, GenerateKeyRequest{
		KeyType: "ecdsa-256",
		Name:    "lifecycle-key-" + suffix,
	})
	if err != nil {
		t.Fatalf("GenerateKeyDetail: %v", err)
	}
	if detail.KeyType != "ecdsa-256" || detail.KeySize == nil || *detail.KeySize != 256 || detail.Curve == "" {
		t.Fatalf("key metadata = %+v", detail)
	}
	if detail.PublicKeyFingerprint == "" || detail.Status != KeyStatusActive || detail.StatusChangedAt == nil {
		t.Fatalf("key status metadata = %+v", detail)
	}

	// List filter includes metadata and status.
	page, err := svc.QueryKeys(ctx, ListKeysRequest{Status: KeyStatusActive})
	if err != nil || page.Total != 1 || page.Items[0].Status != KeyStatusActive {
		t.Fatalf("QueryKeys active = %+v, err=%v", page, err)
	}

	// ACTIVE -> ARCHIVED -> ACTIVE is allowed.
	if _, err := svc.UpdateKeyStatus(ctx, detail.ID, KeyStatusArchived); err != nil {
		t.Fatalf("UpdateKeyStatus archived: %v", err)
	}
	if _, err := svc.UpdateKeyStatus(ctx, detail.ID, KeyStatusActive); err != nil {
		t.Fatalf("UpdateKeyStatus active again: %v", err)
	}

	// COMPROMISED blocks sensitive operations and signing.
	if _, err := svc.UpdateKeyStatus(ctx, detail.ID, KeyStatusCompromised); err != nil {
		t.Fatalf("UpdateKeyStatus compromised: %v", err)
	}
	if _, _, err := svc.ReadKey(ctx, detail.ID); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("ReadKey compromised kind error = %v", err)
	}
	if _, _, err := svc.RenderKey(ctx, ExportKeyRequest{ID: detail.ID}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("RenderKey compromised kind error = %v", err)
	}
	if _, _, err := svc.GetParsedKey(ctx, detail.ID); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("GetParsedKey compromised kind error = %v", err)
	}
	if _, err := svc.IssueCertificate(ctx, IssueRequest{
		Type:      pki.TypeRootCA,
		Subject:   pkix.Name{CommonName: "blocked root " + suffix},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyID:     detail.ID,
		KeyUsages: []string{"cert-sign", "crl-sign"},
	}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("IssueCertificate with compromised key kind error = %v", err)
	}

	// COMPROMISED cannot return to ACTIVE.
	if _, err := svc.UpdateKeyStatus(ctx, detail.ID, KeyStatusActive); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("COMPROMISED -> ACTIVE kind error = %v", err)
	}

	// COMPROMISED -> DESTROYED; DESTROYED is terminal.
	if _, err := svc.UpdateKeyStatus(ctx, detail.ID, KeyStatusDestroyed); err != nil {
		t.Fatalf("UpdateKeyStatus destroyed: %v", err)
	}
	if _, err := svc.UpdateKeyStatus(ctx, detail.ID, KeyStatusActive); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("DESTROYED -> ACTIVE kind error = %v", err)
	}
	if _, err := svc.UpdateKeyStatus(ctx, detail.ID, "BOGUS"); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("invalid key status kind error = %v", err)
	}

	// Status changes are audited.
	events, err := svc.QueryAuditEvents(ctx, AuditEventFilter{EventType: "KEY_STATUS_CHANGED", EntityID: detail.ID})
	if err != nil || events.Total < 4 {
		t.Fatalf("KEY_STATUS_CHANGED audit total=%d err=%v", events.Total, err)
	}
}

func TestCompromisedIssuerKeyBlocksCertificateSigning(t *testing.T) {
	svc, ctx := newIsolatedService(t, "issuer-compromised")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	rootKey, err := svc.GenerateKeyDetail(ctx, GenerateKeyRequest{KeyType: "ed25519", Name: "issuer-key-" + suffix})
	if err != nil {
		t.Fatalf("GenerateKeyDetail: %v", err)
	}
	root, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Type:      pki.TypeRootCA,
		Subject:   pkix.Name{CommonName: "Compromised Issuer Root " + suffix},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(168 * time.Hour),
		KeyID:     rootKey.ID,
		KeyUsages: []string{"cert-sign", "crl-sign"},
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail: %v", err)
	}
	if _, err := svc.UpdateKeyStatus(ctx, rootKey.ID, KeyStatusCompromised); err != nil {
		t.Fatalf("UpdateKeyStatus compromised: %v", err)
	}
	if _, err := svc.IssueCertificate(ctx, IssueRequest{
		Type:      pki.TypeLeaf,
		Subject:   pkix.Name{CommonName: "blocked-leaf-" + suffix},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(1 * time.Hour),
		KeyType:   "ed25519",
		IssuerID:  root.ID,
		KeyUsages: []string{"digital-signature"},
	}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("IssueCertificate with compromised issuer kind error = %v", err)
	}
}
