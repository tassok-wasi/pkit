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
	"strings"
	"testing"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/pki"
)

func TestNameConstraintsPolicyAndCRLInvalidityDate(t *testing.T) {
	svc, ctx := newIsolatedService(t, "extensions")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	zero := 0
	root, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Type:                pki.TypeRootCA,
		Subject:             pkix.Name{CommonName: "Constrained Root " + suffix},
		NotBefore:           time.Now(),
		NotAfter:            time.Now().Add(168 * time.Hour),
		KeyType:             "ed25519",
		KeyUsages:           []string{"cert-sign", "crl-sign"},
		PermittedDNSDomains: []string{"example.com"},
		ExcludedDNSDomains:  []string{"forbidden.example.com"},
		PermittedIPRanges:   []string{"10.0.0.0/8"},
		PolicyOIDs:          []string{"1.2.3.4.5"},
		InhibitAnyPolicy:    &zero,
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail constrained root: %v", err)
	}
	rootCert, err := svc.GetParsedCertificate(ctx, root.ID)
	if err != nil {
		t.Fatalf("GetParsedCertificate: %v", err)
	}
	if len(rootCert.PermittedDNSDomains) == 0 || len(rootCert.PermittedIPRanges) == 0 || len(rootCert.PolicyIdentifiers) == 0 {
		t.Fatalf("constraints/policy not embedded: %+v", rootCert)
	}
	if !rootCert.PermittedDNSDomainsCritical || !rootCert.InhibitAnyPolicyZero {
		t.Fatalf("expected critical constraints and inhibitAnyPolicy=0")
	}

	leaf, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Type:       pki.TypeLeaf,
		Subject:    pkix.Name{CommonName: "ok.example.com"},
		NotBefore:  time.Now(),
		NotAfter:   time.Now().Add(24 * time.Hour),
		KeyType:    "ed25519",
		IssuerID:   root.ID,
		PolicyOIDs: []string{"1.2.3.4.5"},
		SANs:       pki.SANs{DNSNames: []string{"ok.example.com"}},
	})
	if err != nil {
		t.Fatalf("issue permitted leaf: %v", err)
	}
	if _, err := svc.IssueCertificate(ctx, IssueRequest{
		Type:      pki.TypeLeaf,
		Subject:   pkix.Name{CommonName: "forbidden.example.com"},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyType:   "ed25519",
		IssuerID:  root.ID,
		SANs:      pki.SANs{DNSNames: []string{"forbidden.example.com"}},
	}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("excluded DNS issuance err = %v, want validation", err)
	}
	if _, err := svc.IssueCertificate(ctx, IssueRequest{
		Type:      pki.TypeLeaf,
		Subject:   pkix.Name{CommonName: "outside.test"},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyType:   "ed25519",
		IssuerID:  root.ID,
		SANs:      pki.SANs{DNSNames: []string{"outside.test"}},
	}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("unpermitted DNS issuance err = %v, want validation", err)
	}

	invalidity := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	if err := svc.RevokeCertificateWithOptions(ctx, leaf.ID, RevokeOptions{Reason: "key-compromise", InvalidityDate: &invalidity}); err != nil {
		t.Fatalf("RevokeCertificateWithOptions: %v", err)
	}
	crl, err := svc.GenerateCRLDetail(ctx, GenerateCRLRequest{IssuerID: root.ID})
	if err != nil {
		t.Fatalf("GenerateCRLDetail: %v", err)
	}
	if len(crl.Entries) != 1 || crl.Entries[0].InvalidityDate == nil || !crl.Entries[0].InvalidityDate.Equal(invalidity) {
		t.Fatalf("CRL entry invalidity date = %+v, want %s", crl.Entries, invalidity)
	}
	parsedCRL, err := svc.GetParsedCRL(ctx, crl.ID)
	if err != nil {
		t.Fatalf("GetParsedCRL: %v", err)
	}
	found := false
	for _, ext := range parsedCRL.RevokedCertificateEntries[0].Extensions {
		if ext.Id.Equal([]int{2, 5, 29, 24}) {
			found = true
		}
	}
	if !found {
		t.Fatalf("generated CRL entry lacks invalidityDate extension")
	}
}

func TestTemplateConstraintValidationAndCSRPolicyEnforcement(t *testing.T) {
	svc, ctx := newIsolatedService(t, "csr-policy")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)

	tpl, err := svc.CreateCertificateTemplateDetail(ctx, CertificateTemplateRequest{
		Name:             "policy-" + suffix,
		CertType:         "LEAF",
		KeyAlgorithm:     "ed25519",
		KeyUsage:         "digital-signature",
		ExtendedKeyUsage: "server-auth",
		ValidityHours:    24,
		PolicyOIDs:       "1.2.3.4.5",
	})
	if err != nil {
		t.Fatalf("CreateCertificateTemplateDetail: %v", err)
	}
	if _, err := svc.CreateCertificateTemplateDetail(ctx, CertificateTemplateRequest{
		Name: "bad-leaf-" + suffix, CertType: "LEAF", ValidityHours: 24, PermittedDNSDomains: "example.com",
	}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("leaf template with name constraints err = %v, want validation", err)
	}

	// Create a template with allowed SAN and sign a conforming CSR.
	sanTpl, err := svc.CreateCertificateTemplateDetail(ctx, CertificateTemplateRequest{
		Name:             "san-policy-" + suffix,
		CertType:         "LEAF",
		KeyAlgorithm:     "ed25519",
		KeyUsage:         "digital-signature",
		ExtendedKeyUsage: "server-auth",
		ValidityHours:    12,
		SANs:             []SAN{{Kind: "DNS", Value: "app.example.com"}},
	})
	if err != nil {
		t.Fatalf("CreateCertificateTemplateDetail SAN: %v", err)
	}
	goodCSR, err := svc.GenerateCSRDetail(ctx, GenerateCSRRequest{
		Subject: pkix.Name{CommonName: "csr-policy-" + suffix},
		SANs:    pki.SANs{DNSNames: []string{"app.example.com"}},
		KeyType: "ed25519",
	})
	if err != nil {
		t.Fatalf("GenerateCSRDetail good: %v", err)
	}
	signed, err := svc.SignCSRDetail(ctx, SignCSRRequest{
		ID:         goodCSR.ID,
		Type:       "LEAF",
		IssuerID:   root.ID,
		TemplateID: sanTpl.ID,
	})
	if err != nil {
		t.Fatalf("SignCSRDetail within policy: %v", err)
	}
	if signed.TemplateID != sanTpl.ID {
		t.Fatalf("signed template ID = %q, want %q", signed.TemplateID, sanTpl.ID)
	}

	cases := []struct {
		name string
		req  SignCSRRequest
		gen  GenerateCSRRequest
	}{
		{
			name: "disallowed SAN",
			req:  SignCSRRequest{Type: "LEAF", IssuerID: root.ID, TemplateID: sanTpl.ID},
			gen:  GenerateCSRRequest{Subject: pkix.Name{CommonName: "bad-san-" + suffix}, SANs: pki.SANs{DNSNames: []string{"evil.example.com"}}, KeyType: "ed25519"},
		},
		{
			name: "disallowed type",
			req:  SignCSRRequest{Type: "INTERMEDIATE", IssuerID: root.ID, TemplateID: sanTpl.ID},
			gen:  GenerateCSRRequest{Subject: pkix.Name{CommonName: "bad-type-" + suffix}, SANs: pki.SANs{DNSNames: []string{"app.example.com"}}, KeyType: "ed25519"},
		},
		{
			name: "TTL exceeds template cap",
			req:  SignCSRRequest{Type: "LEAF", NotBefore: time.Now(), NotAfter: time.Now().Add(48 * time.Hour), IssuerID: root.ID, TemplateID: sanTpl.ID},
			gen:  GenerateCSRRequest{Subject: pkix.Name{CommonName: "bad-ttl-" + suffix}, SANs: pki.SANs{DNSNames: []string{"app.example.com"}}, KeyType: "ed25519"},
		},
		{
			name: "key type not allowed",
			req:  SignCSRRequest{Type: "LEAF", IssuerID: root.ID, TemplateID: sanTpl.ID},
			gen:  GenerateCSRRequest{Subject: pkix.Name{CommonName: "bad-key-" + suffix}, SANs: pki.SANs{DNSNames: []string{"app.example.com"}}, KeyType: "ecdsa-256"},
		},
		{
			name: "usage exceeds template",
			req:  SignCSRRequest{Type: "LEAF", IssuerID: root.ID, TemplateID: sanTpl.ID, ExtKeyUsages: []string{"client-auth"}},
			gen:  GenerateCSRRequest{Subject: pkix.Name{CommonName: "bad-eku-" + suffix}, SANs: pki.SANs{DNSNames: []string{"app.example.com"}}, KeyType: "ed25519"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			csr, err := svc.GenerateCSRDetail(ctx, tc.gen)
			if err != nil {
				t.Fatalf("GenerateCSRDetail: %v", err)
			}
			tc.req.ID = csr.ID
			if _, err := svc.SignCSR(ctx, tc.req); !pkgerr.IsKind(err, pkgerr.KindValidation) {
				t.Fatalf("SignCSR policy error = %v, want validation", err)
			}
		})
	}
	_ = tpl
}

func TestCrossSignCeremonyAndBundleImport(t *testing.T) {
	svc, ctx := newIsolatedService(t, "ceremony")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	rootA := issueTestRoot(t, svc, ctx, "A-"+suffix)
	rootB := issueTestRoot(t, svc, ctx, "B-"+suffix)

	crossed, err := svc.CrossSignCertificateDetail(ctx, CrossSignRequest{ID: rootA.ID, IssuerID: rootB.ID, TTL: "24h"})
	if err != nil {
		t.Fatalf("CrossSignCertificateDetail: %v", err)
	}
	crossedDB, err := svc.GetCertificate(ctx, crossed.ID)
	if err != nil {
		t.Fatalf("GetCertificate crossed: %v", err)
	}
	rootBCert, _ := svc.GetParsedCertificate(ctx, rootB.ID)
	crossedCert, err := svc.GetParsedCertificate(ctx, crossed.ID)
	if err != nil {
		t.Fatalf("GetParsedCertificate crossed: %v", err)
	}
	if err := crossedCert.CheckSignatureFrom(rootBCert); err != nil {
		t.Fatalf("cross-signed cert signature: %v", err)
	}
	if crossedCert.Subject.CommonName != rootA.CommonName || crossedDB.IssuerID.String != rootB.ID {
		t.Fatalf("cross-signed subject/issuer mismatch: %+v", crossed)
	}

	// Multi-PEM chain import in leaf-first order binds issuer before leaf.
	leaf := issueTestLeaf(t, svc, ctx, rootA.ID, "bundle-"+suffix+".example.com", "24h")
	leafPEM, _ := svc.RenderCertificate(ctx, ExportRequest{ID: leaf.ID, Format: "pem"})
	rootPEM, _ := svc.RenderCertificate(ctx, ExportRequest{ID: rootA.ID, Format: "pem"})
	bundleData := append(append([]byte{}, leafPEM.Content...), rootPEM.Content...)
	otherSvc, otherCtx := newIsolatedService(t, "bundle-import")
	imported, err := otherSvc.ImportCertificateBundle(otherCtx, ImportBundleRequest{Data: bundleData})
	if err != nil {
		t.Fatalf("ImportCertificateBundle chain: %v", err)
	}
	if imported.Imported != 2 || imported.Skipped != 0 {
		t.Fatalf("chain import result = %+v", imported)
	}
	var importedLeaf, importedRoot CertificateDetail
	for _, cert := range imported.Certificates {
		if cert.Type == "CA" {
			importedRoot = cert
		} else {
			importedLeaf = cert
		}
	}
	if importedLeaf.ID == "" || importedRoot.ID == "" || importedLeaf.IssuerID != importedRoot.ID {
		t.Fatalf("imported chain linkage wrong: leaf=%+v root=%+v", importedLeaf, importedRoot)
	}
	again, err := otherSvc.ImportCertificateBundle(otherCtx, ImportBundleRequest{Data: bundleData})
	if err != nil || again.Imported != 0 || again.Skipped != 2 {
		t.Fatalf("idempotent import = %+v, err=%v", again, err)
	}

	// PKCS#12 round trip with private key import.
	p12, err := svc.RenderCertificateBundle(ctx, ExportBundleRequest{ID: leaf.ID, Format: "pkcs12", PassPhrase: "secret"})
	if err != nil {
		t.Fatalf("RenderCertificateBundle pkcs12: %v", err)
	}
	p12Svc, p12Ctx := newIsolatedService(t, "p12-import")
	p12Result, err := p12Svc.ImportCertificateBundle(p12Ctx, ImportBundleRequest{Data: p12.Content, Passphrase: "secret", ImportPrivateKey: true})
	if err != nil {
		t.Fatalf("ImportCertificateBundle p12: %v", err)
	}
	if !p12Result.ImportedKey || p12Result.KeyID == "" || p12Result.Imported < 1 {
		t.Fatalf("p12 import result = %+v", p12Result)
	}
	foundKeyMatch := false
	for _, cert := range p12Result.Certificates {
		if cert.KeyID == p12Result.KeyID && cert.CommonName == leaf.CommonName {
			foundKeyMatch = true
		}
	}
	if !foundKeyMatch {
		t.Fatalf("p12 imported cert not bound to imported key: %+v", p12Result)
	}

	// Trust bundle export includes CAs in PEM and PKCS#7.
	trust, err := svc.RenderTrustBundle(ctx, TrustBundleRequest{Format: "pem"})
	if err != nil {
		t.Fatalf("RenderTrustBundle pem: %v", err)
	}
	if strings.Count(string(trust.Content), "BEGIN CERTIFICATE") < 2 {
		t.Fatalf("trust bundle too small: %s", trust.Content)
	}
	p7, err := svc.RenderTrustBundle(ctx, TrustBundleRequest{Format: "pkcs7"})
	if err != nil || !strings.Contains(string(p7.Content), "BEGIN PKCS7") {
		t.Fatalf("RenderTrustBundle pkcs7 err=%v content=%s", err, p7.Content)
	}
	p7Svc, p7Ctx := newIsolatedService(t, "p7-import")
	p7Result, err := p7Svc.ImportCertificateBundle(p7Ctx, ImportBundleRequest{Data: p7.Content})
	if err != nil || p7Result.Imported < 2 {
		t.Fatalf("PKCS#7 trust bundle import = %+v err=%v", p7Result, err)
	}
}

func TestRenewalKeyStrategyAndTemplateDrivenRenewal(t *testing.T) {
	svc, ctx := newIsolatedService(t, "renewal-policy")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)
	tpl, err := svc.CreateCertificateTemplateDetail(ctx, CertificateTemplateRequest{
		Name:          "renew-tpl-" + suffix,
		CertType:      "LEAF",
		KeyAlgorithm:  "ecdsa-256",
		KeyUsage:      "digital-signature",
		ValidityHours: 48,
	})
	if err != nil {
		t.Fatalf("CreateCertificateTemplateDetail: %v", err)
	}
	leaf, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Type:       pki.TypeLeaf,
		Subject:    pkix.Name{CommonName: "renew-" + suffix + ".example.com"},
		NotBefore:  time.Now(),
		NotAfter:   time.Now().Add(2 * time.Hour),
		IssuerID:   root.ID,
		TemplateID: tpl.ID,
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail: %v", err)
	}
	// Default rotation keeps original algorithm and applies template validity.
	rotated, err := svc.RenewCertificate(ctx, RenewCertificateRequest{ID: leaf.ID})
	if err != nil {
		t.Fatalf("RenewCertificate rotate: %v", err)
	}
	if rotated.KeyID == leaf.KeyID || rotated.KeyAlgorithm != "ECDSA" || rotated.TemplateID != tpl.ID {
		t.Fatalf("rotated cert = %+v", rotated)
	}
	if got := rotated.NotAfter.Sub(rotated.NotBefore); got < 47*time.Hour || got > 49*time.Hour {
		t.Fatalf("template-driven renewal validity = %v, want ~48h", got)
	}
	// Reuse key explicitly.
	reused, err := svc.RenewCertificate(ctx, RenewCertificateRequest{ID: rotated.ID, KeepKey: true})
	if err != nil {
		t.Fatalf("RenewCertificate keep key: %v", err)
	}
	if reused.KeyID != rotated.KeyID {
		t.Fatalf("expected key reuse: got %s want %s", reused.KeyID, rotated.KeyID)
	}
	// Renewal setting drives bulk/expiring defaults.
	if _, err := svc.SetSetting(ctx, SettingRenewalKeyStrategy, "reuse"); err != nil {
		t.Fatalf("SetSetting renewal strategy: %v", err)
	}
	fresh := issueTestLeaf(t, svc, ctx, root.ID, "bulk-reuse-"+suffix+".example.com", "1h")
	bulk, err := svc.BulkRenewCertificates(ctx, BulkRequest{IDs: []string{fresh.ID}})
	if err != nil || bulk.Succeeded != 1 {
		t.Fatalf("BulkRenewCertificates: %+v err=%v", bulk, err)
	}
	renewedBulk, err := svc.GetCertificateDetail(ctx, bulk.Items[0].NewID)
	if err != nil || renewedBulk.KeyID != fresh.KeyID {
		t.Fatalf("bulk renewal did not reuse key: %+v err=%v", renewedBulk, err)
	}
	if _, err := svc.SetSetting(ctx, SettingRenewalKeyStrategy, "rotate"); err != nil {
		t.Fatalf("SetSetting rotate: %v", err)
	}
	expiring, err := svc.RenewExpiringCertificates(ctx, RenewExpiringRequest{WithinDays: 3650})
	if err != nil {
		t.Fatalf("RenewExpiringCertificates: %v", err)
	}
	if expiring.Failed != 0 {
		t.Fatalf("renew expiring failed: %+v", expiring)
	}
}

func TestDoctorReportDetectsProblems(t *testing.T) {
	svc, ctx := newIsolatedService(t, "doctor")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)
	report, err := svc.Doctor(ctx)
	if err != nil {
		t.Fatalf("Doctor: %v", err)
	}
	if !report.OK || len(report.Issues) != 0 {
		t.Fatalf("healthy doctor report = %+v", report)
	}
	if len(report.Warnings) == 0 {
		t.Fatalf("expected CA missing CRL warning")
	}
	// Corrupt audit chain through direct SQL, then confirm Doctor flags it.
	if _, err := svc.db.ExecContext(ctx, "UPDATE audit_events SET details = '{}' WHERE rowid = 1"); err != nil {
		t.Fatalf("corrupt audit event: %v", err)
	}
	report, err = svc.Doctor(ctx)
	if err != nil {
		t.Fatalf("Doctor after corruption: %v", err)
	}
	if report.OK {
		t.Fatalf("expected doctor to detect audit chain corruption: %+v", report)
	}
	_ = root
}
