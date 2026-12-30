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
)

func issueTestLeaf(t *testing.T, svc *Service, ctx context.Context, rootID, cn, ttl string) CertificateDetail {
	t.Helper()
	notBefore, notAfter, err := ValidityFromTTL(ttl)
	if err != nil {
		t.Fatalf("ValidityFromTTL: %v", err)
	}
	cert, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Type:         pki.TypeLeaf,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyType:      "ed25519",
		IssuerID:     rootID,
		KeyUsages:    []string{"digital-signature"},
		ExtKeyUsages: []string{"server-auth"},
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail leaf %s: %v", cn, err)
	}
	return cert
}

func TestCRLDefaultTTLAndAutoGenerateOnRevoke(t *testing.T) {
	svc, ctx := newIsolatedService(t, "crl-automation")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)

	if _, err := svc.SetSetting(ctx, SettingCRLDefaultValidityHours, "12"); err != nil {
		t.Fatalf("SetSetting CRL default: %v", err)
	}
	crl, err := svc.GenerateCRLDetail(ctx, GenerateCRLRequest{IssuerID: root.ID})
	if err != nil {
		t.Fatalf("GenerateCRLDetail default TTL: %v", err)
	}
	if got := crl.NextUpdate.Sub(crl.ThisUpdate); got < 11*time.Hour || got > 13*time.Hour {
		t.Fatalf("default CRL validity = %v, want ~12h", got)
	}

	svc.SetAuditContext("gui", "tester")
	if _, err := svc.SetSetting(ctx, SettingCRLAutoGenerateOnRevoke, "true"); err != nil {
		t.Fatalf("SetSetting auto CRL: %v", err)
	}
	leaf := issueTestLeaf(t, svc, ctx, root.ID, "auto-revoke-"+suffix+".example.test", "24h")
	if err := svc.RevokeCertificate(ctx, leaf.ID, "key-compromise"); err != nil {
		t.Fatalf("RevokeCertificate with auto CRL: %v", err)
	}
	crls, err := svc.QueryCRLs(ctx, ListCRLsRequest{IssuerID: root.ID, SortBy: "crl_number", SortDir: "desc"})
	if err != nil {
		t.Fatalf("QueryCRLs: %v", err)
	}
	if crls.Total != 2 || crls.Items[0].CRLNumber != 2 || crls.Items[0].EntryCount != 1 {
		t.Fatalf("auto generated CRLs = %+v", crls)
	}
	autoCRL, err := svc.GetCRLDetail(ctx, crls.Items[0].ID)
	if err != nil {
		t.Fatalf("GetCRLDetail auto CRL: %v", err)
	}
	if len(autoCRL.Entries) != 1 || autoCRL.Entries[0].SerialNumber != leaf.SerialNumber {
		t.Fatalf("auto CRL entries = %+v", autoCRL.Entries)
	}

	// Auto-generated CRL audit events have source system.
	events, err := svc.QueryAuditEvents(ctx, AuditEventFilter{EventType: "CRL_GENERATED", Source: "system"})
	if err != nil || events.Total < 1 {
		t.Fatalf("system CRL_GENERATED audit total=%d err=%v", events.Total, err)
	}

	// With auto disabled, revoking another leaf does not add a CRL.
	if _, err := svc.SetSetting(ctx, SettingCRLAutoGenerateOnRevoke, "false"); err != nil {
		t.Fatalf("SetSetting auto CRL false: %v", err)
	}
	leaf2 := issueTestLeaf(t, svc, ctx, root.ID, "manual-revoke-"+suffix+".example.test", "24h")
	if err := svc.RevokeCertificate(ctx, leaf2.ID, "superseded"); err != nil {
		t.Fatalf("RevokeCertificate manual CRL: %v", err)
	}
	after, err := svc.QueryCRLs(ctx, ListCRLsRequest{IssuerID: root.ID})
	if err != nil || after.Total != 2 {
		t.Fatalf("CRLs after auto disabled total=%d err=%v", after.Total, err)
	}
}

func TestAutoCRLFailureDoesNotFailRevocation(t *testing.T) {
	svc, ctx := newIsolatedService(t, "crl-auto-failure")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)
	leaf := issueTestLeaf(t, svc, ctx, root.ID, "auto-crl-fail-"+suffix+".example.test", "24h")

	if _, err := svc.SetSetting(ctx, SettingCRLAutoGenerateOnRevoke, "true"); err != nil {
		t.Fatalf("SetSetting auto CRL: %v", err)
	}
	// Compromising the issuer key makes auto-CRL generation fail.
	if _, err := svc.UpdateKeyStatus(ctx, root.KeyID, KeyStatusCompromised); err != nil {
		t.Fatalf("UpdateKeyStatus compromised: %v", err)
	}
	if err := svc.RevokeCertificate(ctx, leaf.ID, "key-compromise"); err != nil {
		t.Fatalf("RevokeCertificate should succeed despite auto-CRL failure: %v", err)
	}
	cert, err := svc.GetCertificateDetail(ctx, leaf.ID)
	if err != nil || !cert.IsRevoked {
		t.Fatalf("certificate not revoked: %+v, err=%v", cert, err)
	}
	crls, err := svc.ListCRLSummaries(ctx, ListCRLsRequest{IssuerID: root.ID})
	if err != nil || len(crls) != 0 {
		t.Fatalf("unexpected CRLs after failed auto generation: %+v, err=%v", crls, err)
	}
	events, err := svc.QueryAuditEvents(ctx, AuditEventFilter{EventType: "CRL_AUTO_GENERATE_FAILED", Source: "system"})
	if err != nil || events.Total != 1 {
		t.Fatalf("CRL_AUTO_GENERATE_FAILED audit total=%d err=%v", events.Total, err)
	}
}

func TestListCRLSummariesHonorsExpiryFilters(t *testing.T) {
	svc, ctx := newIsolatedService(t, "crl-summary-filter")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)
	if _, err := svc.GenerateCRLDetail(ctx, GenerateCRLRequest{IssuerID: root.ID, TTL: "24h"}); err != nil {
		t.Fatalf("GenerateCRLDetail: %v", err)
	}
	future, err := svc.ListCRLSummaries(ctx, ListCRLsRequest{ExpiresAfter: time.Now().Add(48 * time.Hour)})
	if err != nil || len(future) != 0 {
		t.Fatalf("ListCRLSummaries future filter = %+v, err=%v", future, err)
	}
	all, err := svc.ListCRLSummaries(ctx, ListCRLsRequest{})
	if err != nil || len(all) != 1 {
		t.Fatalf("ListCRLSummaries all = %+v, err=%v", all, err)
	}
}

func TestRenewCertificateAndSchedulingQueries(t *testing.T) {
	svc, ctx := newIsolatedService(t, "renew-scheduling")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)

	leaf := issueTestLeaf(t, svc, ctx, root.ID, "renew-"+suffix+".example.test", "2h")

	// KeepKey renewal reuses the key and links renewal metadata.
	sameKey, err := svc.RenewCertificate(ctx, RenewCertificateRequest{ID: leaf.ID, KeepKey: true})
	if err != nil {
		t.Fatalf("RenewCertificate keep key: %v", err)
	}
	if sameKey.KeyID != leaf.KeyID || sameKey.RenewedFromID != leaf.ID {
		t.Fatalf("same-key renewal detail = %+v", sameKey)
	}
	oldDetail, err := svc.GetCertificateDetail(ctx, leaf.ID)
	if err != nil || oldDetail.SupersededByID != sameKey.ID || !oldDetail.IsRevoked {
		t.Fatalf("old cert after renewal = %+v, err=%v", oldDetail, err)
	}

	// New-key renewal generates a new key.
	newKey, err := svc.RenewCertificate(ctx, RenewCertificateRequest{ID: sameKey.ID, KeepKey: false})
	if err != nil {
		t.Fatalf("RenewCertificate new key: %v", err)
	}
	if newKey.KeyID == "" || newKey.KeyID == sameKey.KeyID {
		t.Fatalf("new-key renewal did not rotate key: %+v", newKey)
	}

	// Expiring certificate query.
	shortLived := issueTestLeaf(t, svc, ctx, root.ID, "short-"+suffix+".example.test", "1h")
	longLived := issueTestLeaf(t, svc, ctx, root.ID, "long-"+suffix+".example.test", "48h")
	expiring, err := svc.ListExpiringCertificates(ctx, 2*time.Hour)
	if err != nil {
		t.Fatalf("ListExpiringCertificates: %v", err)
	}
	foundShort := false
	for _, item := range expiring {
		if item.ID == shortLived.ID {
			foundShort = true
		}
		if item.ID == longLived.ID || item.IsRevoked {
			t.Fatalf("unexpected certificate in expiring list: %+v", item)
		}
	}
	if !foundShort {
		t.Fatalf("ListExpiringCertificates did not include short-lived cert: %+v", expiring)
	}
	if _, err := svc.ListExpiringCertificates(ctx, 0); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("ListExpiringCertificates zero window kind error = %v", err)
	}

	// Expired CRL query.
	crl, err := svc.GenerateCRLDetail(ctx, GenerateCRLRequest{IssuerID: root.ID, TTL: "24h"})
	if err != nil {
		t.Fatalf("GenerateCRLDetail: %v", err)
	}
	if expired, err := svc.ListExpiredCRLs(ctx); err != nil || len(expired) != 0 {
		t.Fatalf("ListExpiredCRLs before expiry = %+v, err=%v", expired, err)
	}
	past := time.Now().UTC().Add(-2 * time.Hour)
	if _, err := svc.db.ExecContext(ctx, `UPDATE crls SET this_update = ?, next_update = ? WHERE id = ?`,
		past, past.Add(time.Hour), crl.ID); err != nil {
		t.Fatalf("expire CRL: %v", err)
	}
	expired, err := svc.ListExpiredCRLs(ctx)
	if err != nil || len(expired) != 1 || expired[0].ID != crl.ID {
		t.Fatalf("ListExpiredCRLs = %+v, err=%v", expired, err)
	}
}
