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
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/testutil"
)

func newIsolatedService(t *testing.T, prefix string) (*Service, context.Context) {
	t.Helper()
	db, err := testutil.InitializeTestDB(fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()), store.Schema)
	if err != nil {
		t.Fatalf("InitializeTestDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return New(db, sqlc.New(db)), context.Background()
}

func issueTestRoot(t *testing.T, svc *Service, ctx context.Context, suffix string) CertificateDetail {
	t.Helper()
	root, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Type:      pki.TypeRootCA,
		Subject:   pkix.Name{CommonName: "Feature Root " + suffix},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(168 * time.Hour),
		KeyType:   "ed25519",
		KeyUsages: []string{"cert-sign", "crl-sign"},
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail root: %v", err)
	}
	return root
}

func TestTemplateApplicationDuringIssuanceAndSigning(t *testing.T) {
	svc, ctx := newIsolatedService(t, "template-feature")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)

	tpl, err := svc.CreateCertificateTemplateDetail(ctx, CertificateTemplateRequest{
		Name:             "Leaf template " + suffix,
		Description:      "defaults",
		CertType:         "LEAF",
		KeyAlgorithm:     "ecdsa-256",
		KeyUsage:         "digital-signature",
		ExtendedKeyUsage: "server-auth",
		ValidityHours:    24,
	})
	if err != nil {
		t.Fatalf("CreateCertificateTemplateDetail: %v", err)
	}

	// Template fills omitted type, TTL, algorithm, and usages.
	cert, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Subject:    pkix.Name{CommonName: "templated-" + suffix + ".example.test"},
		IssuerID:   root.ID,
		TemplateID: tpl.ID,
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail from template: %v", err)
	}
	if cert.TemplateID != tpl.ID || cert.Type != "LEAF" || cert.KeyAlgorithm != "ECDSA" {
		t.Fatalf("unexpected templated cert: %+v", cert)
	}
	if len(cert.KeyUsage) != 1 || cert.KeyUsage[0] != "digital-signature" {
		t.Fatalf("templated key usage = %+v", cert.KeyUsage)
	}
	if len(cert.ExtendedKeyUsage) != 1 || cert.ExtendedKeyUsage[0] != "server-auth" {
		t.Fatalf("templated EKU = %+v", cert.ExtendedKeyUsage)
	}
	if got := cert.NotAfter.Sub(cert.NotBefore); got < 23*time.Hour || got > 25*time.Hour {
		t.Fatalf("templated validity = %v, want ~24h", got)
	}

	// Explicit values override template defaults.
	override, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Type:       pki.TypeLeaf,
		Subject:    pkix.Name{CommonName: "override-" + suffix + ".example.test"},
		NotBefore:  time.Now(),
		NotAfter:   time.Now().Add(1 * time.Hour),
		KeyType:    "ed25519",
		IssuerID:   root.ID,
		TemplateID: tpl.ID,
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail override: %v", err)
	}
	if override.TemplateID != tpl.ID || override.KeyAlgorithm != "Ed25519" {
		t.Fatalf("override cert = %+v", override)
	}
	if got := override.NotAfter.Sub(override.NotBefore); got < 50*time.Minute || got > 70*time.Minute {
		t.Fatalf("override validity = %v, want ~1h", got)
	}

	// Unsafe explicit override is rejected by PKI rules.
	if _, err := svc.IssueCertificate(ctx, IssueRequest{
		Subject:    pkix.Name{CommonName: "unsafe-" + suffix},
		IssuerID:   root.ID,
		TemplateID: tpl.ID,
		KeyUsages:  []string{"cert-sign"},
	}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("unsafe leaf key usage kind error = %v, want validation", err)
	}

	// CSR signing applies the template and records its ID.
	csr, err := svc.GenerateCSRDetail(ctx, GenerateCSRRequest{
		Subject: pkix.Name{CommonName: "csr-template-" + suffix},
		KeyType: "ecdsa-256",
	})
	if err != nil {
		t.Fatalf("GenerateCSRDetail: %v", err)
	}
	signed, err := svc.SignCSRDetail(ctx, SignCSRRequest{
		ID:         csr.ID,
		IssuerID:   root.ID,
		TemplateID: tpl.ID,
	})
	if err != nil {
		t.Fatalf("SignCSRDetail with template: %v", err)
	}
	if signed.TemplateID != tpl.ID || signed.Type != "LEAF" {
		t.Fatalf("signed cert template fields = %+v", signed)
	}
	if got := signed.NotAfter.Sub(signed.NotBefore); got < 23*time.Hour || got > 25*time.Hour {
		t.Fatalf("signed validity = %v, want ~24h", got)
	}

	// Deleting the template sets template_id to NULL without affecting certs.
	if err := svc.DeleteCertificateTemplate(ctx, tpl.ID); err != nil {
		t.Fatalf("DeleteCertificateTemplate: %v", err)
	}
	afterDelete, err := svc.GetCertificateDetail(ctx, cert.ID)
	if err != nil {
		t.Fatalf("GetCertificateDetail after template delete: %v", err)
	}
	if afterDelete.TemplateID != "" {
		t.Fatalf("template_id after delete = %q, want empty", afterDelete.TemplateID)
	}
}

func TestKeylessExternalCSRFlows(t *testing.T) {
	svc, ctx := newIsolatedService(t, "keyless-feature")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)

	externalCert := func(cn string) CertificateDetail {
		t.Helper()
		extKey, err := pki.GetKey(pki.ED25519)
		if err != nil {
			t.Fatalf("external key: %v", err)
		}
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: cn},
			DNSNames: []string{cn + ".example.test"},
		}, extKey.PrivateKey)
		if err != nil {
			t.Fatalf("create CSR: %v", err)
		}
		csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
		imported, err := svc.ImportCSRDetail(ctx, csrPEM)
		if err != nil {
			t.Fatalf("ImportCSRDetail: %v", err)
		}
		if !imported.IsExternal || imported.KeyID != "" {
			t.Fatalf("imported CSR should be external/keyless: %+v", imported)
		}
		cert, err := svc.SignCSRDetail(ctx, SignCSRRequest{
			ID:           imported.ID,
			Type:         "LEAF",
			NotBefore:    time.Now(),
			NotAfter:     time.Now().Add(12 * time.Hour),
			KeyUsages:    []string{"digital-signature"},
			ExtKeyUsages: []string{"server-auth"},
			IssuerID:     root.ID,
		})
		if err != nil {
			t.Fatalf("SignCSRDetail external: %v", err)
		}
		if !cert.IsKeyless || cert.KeyID != "" {
			t.Fatalf("signed external cert should be keyless: %+v", cert)
		}
		return cert
	}

	cert := externalCert("external-" + suffix + ".example.test")

	// Summary and detail expose keyless flag; verify chain still works.
	page, err := svc.QueryCertificates(ctx, ListCertificatesRequest{Search: cert.CommonName})
	if err != nil || len(page.Items) != 1 || !page.Items[0].IsKeyless {
		t.Fatalf("QueryCertificates keyless flag = %+v, err=%v", page, err)
	}
	if _, err := svc.VerifyCertificateChain(ctx, cert.ID); err != nil {
		t.Fatalf("VerifyCertificateChain keyless: %v", err)
	}

	// Bundle export refuses keyless certs.
	if _, err := svc.RenderCertificateBundle(ctx, ExportBundleRequest{ID: cert.ID}); !pkgerr.IsKind(err, pkgerr.KindUnsupported) {
		t.Fatalf("RenderCertificateBundle keyless kind error = %v, want unsupported", err)
	}

	// Renewing keyless cert with same key is rejected; new key succeeds.
	if _, err := svc.RenewCertificate(ctx, RenewCertificateRequest{ID: cert.ID, KeepKey: true}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("RenewCertificate keyless KeepKey kind error = %v, want validation", err)
	}
	rotated, err := svc.RotateCertificateDetail(ctx, RotateRequest{ID: cert.ID, IssuerID: root.ID, KeyType: "ed25519"})
	if err != nil {
		t.Fatalf("RotateCertificateDetail keyless: %v", err)
	}
	if rotated.IsKeyless || rotated.KeyID == "" || rotated.RenewedFromID != cert.ID {
		t.Fatalf("rotated keyless detail = %+v", rotated)
	}

	// CSR-signed certificates have a typed in-use dependency on deletion.
	toDelete := externalCert("delete-" + suffix + ".example.test")
	if err := svc.DeleteCertificate(ctx, toDelete.ID); !pkgerr.IsKind(err, pkgerr.KindInUse) {
		t.Fatalf("DeleteCertificate CSR-signed kind error = %v, want in_use", err)
	}
	if _, err := svc.GetCertificateDetail(ctx, toDelete.ID); err != nil {
		t.Fatalf("certificate should remain after rejected delete: %v", err)
	}

	// Ensure no private-key PEM leaked in DTO JSON.
	encoded := mustJSON(t, rotated)
	if strings.Contains(encoded, "PRIVATE KEY") || strings.Contains(encoded, "PKIT ENCRYPTED") {
		t.Fatalf("certificate detail leaked private key material: %s", encoded)
	}
}

func TestTemplateSubjectAndSANDefaults(t *testing.T) {
	svc, ctx := newIsolatedService(t, "template-profile")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)

	tpl, err := svc.CreateCertificateTemplateDetail(ctx, CertificateTemplateRequest{
		Name:               "Profile template " + suffix,
		Description:        "subject and SAN defaults",
		CertType:           "LEAF",
		KeyAlgorithm:       "ed25519",
		KeyUsage:           "digital-signature",
		ExtendedKeyUsage:   "server-auth",
		ValidityHours:      24,
		CommonName:         "tpl-" + suffix + ".example.test",
		Organization:       "Acme,Platform",
		OrganizationalUnit: "Engineering",
		Locality:           "Jakarta",
		Province:           "DKI",
		Country:            "ID",
		SANs: []SAN{
			{Kind: "DNS", Value: "tpl-" + suffix + ".example.test"},
			{Kind: "DNS", Value: "*.tpl-" + suffix + ".example.test"},
			{Kind: "IP", Value: "10.0.0.10"},
			{Kind: "EMAIL", Value: "ops@example.test"},
			{Kind: "URI", Value: "spiffe://example.test/service"},
		},
	})
	if err != nil {
		t.Fatalf("CreateCertificateTemplateDetail: %v", err)
	}
	if tpl.CommonName != "tpl-"+suffix+".example.test" || tpl.Organization != "Acme,Platform" || len(tpl.SANs) != 5 {
		t.Fatalf("unexpected template detail: %+v", tpl)
	}

	// Issuance with an empty subject and SANs inherits all template profile defaults.
	cert, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		IssuerID:   root.ID,
		TemplateID: tpl.ID,
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail from profile template: %v", err)
	}
	if cert.CommonName != tpl.CommonName || cert.Organization != "Acme,Platform" ||
		cert.OrganizationalUnit != "Engineering" || cert.Locality != "Jakarta" ||
		cert.Province != "DKI" || cert.Country != "ID" {
		t.Fatalf("template subject defaults not applied: %+v", cert)
	}
	sanValues := make(map[string]bool)
	for _, san := range cert.SANs {
		sanValues[san.Kind+":"+san.Value] = true
	}
	for _, want := range []string{
		"DNS:tpl-" + suffix + ".example.test",
		"DNS:*.tpl-" + suffix + ".example.test",
		"IP:10.0.0.10",
		"EMAIL:ops@example.test",
		"URI:spiffe://example.test/service",
	} {
		if !sanValues[want] {
			t.Fatalf("missing template SAN %s in %+v", want, cert.SANs)
		}
	}

	// Explicit subject/SAN values override template defaults per field/kind.
	override, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		IssuerID:   root.ID,
		TemplateID: tpl.ID,
		Subject:    pkix.Name{CommonName: "override-" + suffix + ".example.test"},
		SANs:       pki.SANs{DNSNames: []string{"override-" + suffix + ".example.test"}},
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail override: %v", err)
	}
	if override.CommonName != "override-"+suffix+".example.test" {
		t.Fatalf("explicit common name did not override template: %+v", override)
	}
	var overrideDNS, overrideEmail int
	for _, san := range override.SANs {
		switch san.Kind {
		case "DNS":
			overrideDNS++
		case "EMAIL":
			overrideEmail++
		}
	}
	if overrideDNS != 1 || overrideEmail != 1 {
		t.Fatalf("expected explicit DNS and template email, got %+v", override.SANs)
	}

	// Updating the template replaces SANs instead of appending duplicates.
	tpl.SANs = []SAN{{Kind: "DNS", Value: "updated-" + suffix + ".example.test"}}
	updated, err := svc.UpdateCertificateTemplateDetail(ctx, tpl.ID, CertificateTemplateRequest{
		Name:               tpl.Name,
		Description:        tpl.Description,
		CertType:           tpl.CertType,
		KeyAlgorithm:       tpl.KeyAlgorithm,
		KeyUsage:           tpl.KeyUsage,
		ExtendedKeyUsage:   tpl.ExtendedKeyUsage,
		ValidityHours:      tpl.ValidityHours,
		CommonName:         tpl.CommonName,
		Organization:       tpl.Organization,
		OrganizationalUnit: tpl.OrganizationalUnit,
		Locality:           tpl.Locality,
		Province:           tpl.Province,
		Country:            tpl.Country,
		SANs:               tpl.SANs,
	})
	if err != nil {
		t.Fatalf("UpdateCertificateTemplateDetail: %v", err)
	}
	if len(updated.SANs) != 1 || updated.SANs[0].Value != "updated-"+suffix+".example.test" {
		t.Fatalf("template SANs were not replaced: %+v", updated.SANs)
	}
}
