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
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
)

func TestRenewExpiringAndRegenerateExpiredCRLs(t *testing.T) {
	svc, ctx := newIsolatedService(t, "bulk-lifecycle")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)
	leaf := issueTestLeaf(t, svc, ctx, root.ID, "bulk-expiring-"+suffix+".example.test", "24h")

	result, err := svc.RenewExpiringCertificates(ctx, RenewExpiringRequest{WithinDays: 30})
	if err != nil {
		t.Fatalf("RenewExpiringCertificates: %v", err)
	}
	if result.Succeeded != 1 || result.Skipped != 1 || result.Failed != 0 {
		t.Fatalf("renew expiring result = %+v", result)
	}
	oldCert, err := svc.GetCertificateDetail(ctx, leaf.ID)
	if err != nil {
		t.Fatalf("GetCertificateDetail old leaf: %v", err)
	}
	if !oldCert.IsRevoked || oldCert.SupersededByID == "" {
		t.Fatalf("old leaf was not superseded: %+v", oldCert)
	}

	// Build a manually signed expired CRL and import it.
	issuerCert, err := svc.GetParsedCertificate(ctx, root.ID)
	if err != nil {
		t.Fatalf("GetParsedCertificate root: %v", err)
	}
	issuerKey, _, err := svc.GetParsedKey(ctx, root.KeyID)
	if err != nil {
		t.Fatalf("GetParsedKey root: %v", err)
	}
	issuerSigner, ok := issuerKey.(stdcrypto.Signer)
	if !ok {
		t.Fatal("issuer key is not a crypto.Signer")
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-2 * time.Hour),
		NextUpdate: time.Now().Add(-1 * time.Hour),
	}, issuerCert, issuerSigner)
	if err != nil {
		t.Fatalf("CreateRevocationList: %v", err)
	}
	crlPEM := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER})
	imported, err := svc.ImportCRLDetail(ctx, ImportCRLRequest{CRLPEM: string(crlPEM), IssuerID: root.ID})
	if err != nil {
		t.Fatalf("ImportCRLDetail expired: %v", err)
	}
	if imported.CRLNumber != 1 {
		t.Fatalf("imported CRL number = %d, want 1", imported.CRLNumber)
	}
	refreshed, err := svc.RegenerateExpiredCRLs(ctx)
	if err != nil {
		t.Fatalf("RegenerateExpiredCRLs: %v", err)
	}
	if refreshed.Succeeded != 1 || refreshed.Failed != 0 {
		t.Fatalf("regenerate expired CRLs result = %+v", refreshed)
	}
	newCRL, err := svc.GetCRLDetail(ctx, refreshed.Items[0].NewID)
	if err != nil {
		t.Fatalf("GetCRLDetail refreshed: %v", err)
	}
	if newCRL.CRLNumber != 2 || !newCRL.NextUpdate.After(time.Now()) {
		t.Fatalf("refreshed CRL = %+v", newCRL)
	}
}

func TestBulkDeleteCertificateTemplates(t *testing.T) {
	svc, ctx := newIsolatedService(t, "template-bulk-delete")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	var ids []string
	for i := range 2 {
		created, err := svc.CreateCertificateTemplateDetail(ctx, CertificateTemplateRequest{
			Name:          fmt.Sprintf("bulk-tpl-%d-%s", i, suffix),
			CertType:      "LEAF",
			ValidityHours: 24,
		})
		if err != nil {
			t.Fatalf("CreateCertificateTemplateDetail %d: %v", i, err)
		}
		ids = append(ids, created.ID)
	}
	result, err := svc.BulkDeleteCertificateTemplates(ctx, BulkRequest{IDs: append(ids, "missing")})
	if err != nil {
		t.Fatalf("BulkDeleteCertificateTemplates: %v", err)
	}
	if result.Succeeded != 2 || result.Failed != 1 {
		t.Fatalf("bulk delete templates result = %+v", result)
	}
}

func TestDeleteAndBulkDeleteCRLs(t *testing.T) {
	svc, ctx := newIsolatedService(t, "crl-delete")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)
	crl1, err := svc.GenerateCRLDetail(ctx, GenerateCRLRequest{IssuerID: root.ID})
	if err != nil {
		t.Fatalf("GenerateCRLDetail 1: %v", err)
	}
	crl2, err := svc.GenerateCRLDetail(ctx, GenerateCRLRequest{IssuerID: root.ID})
	if err != nil {
		t.Fatalf("GenerateCRLDetail 2: %v", err)
	}
	if err := svc.DeleteCRL(ctx, crl1.ID); err != nil {
		t.Fatalf("DeleteCRL: %v", err)
	}
	if _, err := svc.GetCRL(ctx, crl1.ID); !pkgerr.IsKind(err, pkgerr.KindNotFound) {
		t.Fatalf("GetCRL deleted err = %v, want not found", err)
	}
	result, err := svc.BulkDeleteCRLs(ctx, BulkRequest{IDs: []string{crl2.ID, "missing"}})
	if err != nil {
		t.Fatalf("BulkDeleteCRLs: %v", err)
	}
	if result.Succeeded != 1 || result.Failed != 1 {
		t.Fatalf("bulk delete crls result = %+v", result)
	}
}

func TestBulkCertificateCSRKeyOperations(t *testing.T) {
	svc, ctx := newIsolatedService(t, "bulk-ops")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)
	leaf1 := issueTestLeaf(t, svc, ctx, root.ID, "bulk-1-"+suffix+".example.test", "24h")
	leaf2 := issueTestLeaf(t, svc, ctx, root.ID, "bulk-2-"+suffix+".example.test", "24h")

	revoked, err := svc.BulkRevokeCertificates(ctx, BulkRequest{IDs: []string{leaf1.ID, leaf2.ID, "missing"}, Reason: "key-compromise"})
	if err != nil {
		t.Fatalf("BulkRevokeCertificates: %v", err)
	}
	if revoked.Succeeded != 2 || revoked.Failed != 1 {
		t.Fatalf("bulk revoke result = %+v", revoked)
	}

	renewed, err := svc.BulkRenewCertificates(ctx, BulkRequest{IDs: []string{leaf1.ID}})
	if err != nil {
		t.Fatalf("BulkRenewCertificates: %v", err)
	}
	if renewed.Succeeded != 0 || renewed.Failed != 1 {
		t.Fatalf("renewing revoked cert should fail: %+v", renewed)
	}
	leaf3 := issueTestLeaf(t, svc, ctx, root.ID, "bulk-3-"+suffix+".example.test", "24h")
	renewed, err = svc.BulkRenewCertificates(ctx, BulkRequest{IDs: []string{leaf3.ID}})
	if err != nil {
		t.Fatalf("BulkRenewCertificates leaf3: %v", err)
	}
	if renewed.Succeeded != 1 || renewed.Items[0].NewID == "" {
		t.Fatalf("bulk renew result = %+v", renewed)
	}

	deleted, err := svc.BulkDeleteCertificates(ctx, BulkRequest{IDs: []string{leaf1.ID, leaf2.ID}})
	if err != nil {
		t.Fatalf("BulkDeleteCertificates: %v", err)
	}
	if deleted.Succeeded != 2 || deleted.Failed != 0 {
		t.Fatalf("bulk delete certs result = %+v", deleted)
	}

	csr1, err := svc.GenerateCSRDetail(ctx, GenerateCSRRequest{
		Subject: pkix.Name{CommonName: "bulk-csr-1-" + suffix},
		KeyType: "ed25519",
	})
	if err != nil {
		t.Fatalf("GenerateCSRDetail 1: %v", err)
	}
	csr2, err := svc.GenerateCSRDetail(ctx, GenerateCSRRequest{
		Subject: pkix.Name{CommonName: "bulk-csr-2-" + suffix},
		KeyType: "ed25519",
	})
	if err != nil {
		t.Fatalf("GenerateCSRDetail 2: %v", err)
	}
	rejected, err := svc.BulkRejectCSRs(ctx, BulkRequest{IDs: []string{csr1.ID, csr2.ID}, Reason: "bulk cleanup"})
	if err != nil {
		t.Fatalf("BulkRejectCSRs: %v", err)
	}
	if rejected.Succeeded != 2 || rejected.Failed != 0 {
		t.Fatalf("bulk reject result = %+v", rejected)
	}

	key1, err := svc.GenerateKeyDetail(ctx, GenerateKeyRequest{Name: "bulk-key-1-" + suffix, KeyType: "ed25519"})
	if err != nil {
		t.Fatalf("GenerateKeyDetail 1: %v", err)
	}
	key2, err := svc.GenerateKeyDetail(ctx, GenerateKeyRequest{Name: "bulk-key-2-" + suffix, KeyType: "ed25519"})
	if err != nil {
		t.Fatalf("GenerateKeyDetail 2: %v", err)
	}
	keysDeleted, err := svc.BulkDeleteKeys(ctx, BulkRequest{IDs: []string{key1.ID, key2.ID}})
	if err != nil {
		t.Fatalf("BulkDeleteKeys: %v", err)
	}
	if keysDeleted.Succeeded != 2 || keysDeleted.Failed != 0 {
		t.Fatalf("bulk delete keys result = %+v", keysDeleted)
	}
	if _, err := svc.BulkDeleteKeys(ctx, BulkRequest{}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("empty bulk request err = %v, want validation", err)
	}
	if _, err := svc.SetSetting(ctx, SettingRenewalWindowDays, "0"); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("zero renewal window setting err = %v, want validation", err)
	}
}

func TestAuditTypeConstraintsAndCatalog(t *testing.T) {
	svc, ctx := newIsolatedService(t, "audit-constraints")

	invalid := []string{
		"INSERT INTO audit_events (event_type) VALUES ('NOT_A_REAL_EVENT')",
		"INSERT INTO audit_events (event_type, entity_type) VALUES ('KEY_CREATED', 'not_an_entity')",
		"INSERT INTO audit_events (event_type, source) VALUES ('KEY_CREATED', 'web')",
	}
	for _, stmt := range invalid {
		if _, err := svc.db.ExecContext(ctx, stmt); err == nil {
			t.Fatalf("expected CHECK constraint failure for %q", stmt)
		}
	}

	catalog := AuditCatalogValues()
	if len(catalog.EventTypes) == 0 || len(catalog.EntityTypes) == 0 || len(catalog.Sources) == 0 {
		t.Fatalf("audit catalog is incomplete: %+v", catalog)
	}
	seen := map[AuditEventType]bool{}
	for _, eventType := range catalog.EventTypes {
		if seen[eventType] {
			t.Fatalf("duplicate event type %q in catalog", eventType)
		}
		seen[eventType] = true
	}
	for entityType, eventType := range auditExportEventTypes {
		if !seen[eventType] {
			t.Fatalf("export event %q for %q missing from catalog", eventType, entityType)
		}
	}
}

func TestAuditHashChainAndExport(t *testing.T) {
	svc, ctx := newIsolatedService(t, "audit-chain")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	if _, err := svc.GenerateKeyDetail(ctx, GenerateKeyRequest{Name: "audit-key-" + suffix, KeyType: "ed25519"}); err != nil {
		t.Fatalf("GenerateKeyDetail: %v", err)
	}
	svc.SetAuditContext("cli", "tester")
	root := issueTestRoot(t, svc, ctx, suffix)

	chain, err := svc.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if !chain.Valid || chain.Hashed == 0 || chain.Total < 2 {
		t.Fatalf("audit chain = %+v", chain)
	}

	jsonArtifact, err := svc.ExportAuditEvents(ctx, AuditEventFilter{}, "json")
	if err != nil {
		t.Fatalf("ExportAuditEvents json: %v", err)
	}
	var events []AuditEventDetail
	if err := json.Unmarshal(jsonArtifact.Content, &events); err != nil {
		t.Fatalf("unmarshal audit json: %v", err)
	}
	if len(events) != chain.Total || events[0].EventHash == "" {
		t.Fatalf("exported events = %d (want %d), first hash %q", len(events), chain.Total, events[0].EventHash)
	}
	csvArtifact, err := svc.ExportAuditEvents(ctx, AuditEventFilter{EventType: "KEY_CREATED"}, "csv")
	if err != nil {
		t.Fatalf("ExportAuditEvents csv: %v", err)
	}
	if !strings.Contains(string(csvArtifact.Content), "event_hash") || !strings.Contains(string(csvArtifact.Content), "KEY_CREATED") {
		t.Fatalf("unexpected audit csv: %s", csvArtifact.Content)
	}
	if _, err := svc.ExportAuditEvents(ctx, AuditEventFilter{}, "xml"); !pkgerr.IsKind(err, pkgerr.KindUnsupported) {
		t.Fatalf("unsupported audit export err = %v, want unsupported", err)
	}

	// Pruning must re-anchor the surviving chain so it still verifies.
	if _, err := svc.PruneAuditEvents(ctx, AuditRetentionRequest{KeepLatest: 1}); err != nil {
		t.Fatalf("PruneAuditEvents: %v", err)
	}
	afterPrune, err := svc.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatalf("VerifyAuditChain after prune: %v", err)
	}
	if !afterPrune.Valid || afterPrune.Total != 2 {
		t.Fatalf("audit chain after prune = %+v", afterPrune)
	}

	if _, err := svc.db.ExecContext(ctx, "UPDATE audit_events SET actor = 'tampered' WHERE entity_id = ?", root.ID); err != nil {
		t.Fatalf("tamper audit event: %v", err)
	}
	broken, err := svc.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatalf("VerifyAuditChain after tamper: %v", err)
	}
	if broken.Valid || broken.BrokenAtID == "" {
		t.Fatalf("tampered audit chain = %+v", broken)
	}
}
