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

func TestCertificateReadValidateDiffAndChainRender(t *testing.T) {
	svc, ctx := newIsolatedService(t, "api-cert")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)
	leaf, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Type:      pki.TypeLeaf,
		Subject:   pkix.Name{CommonName: "api-leaf-" + suffix + ".example.test"},
		IssuerID:  root.ID,
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyType:   "ed25519",
	})
	if err != nil {
		t.Fatalf("issue leaf: %v", err)
	}

	serial, err := svc.GetCertificateSerialNumber(ctx, leaf.ID)
	if err != nil || serial == "" {
		t.Fatalf("GetCertificateSerialNumber = %q, %v", serial, err)
	}
	if _, err := svc.GetCertificateSerialNumber(ctx, "missing"); err == nil {
		t.Fatal("missing certificate serial error = nil")
	}

	res, err := svc.ValidateCertificate(ctx, leaf.ID)
	if err != nil {
		t.Fatalf("ValidateCertificate: %v", err)
	}
	if len(res.Issues) != 0 {
		t.Fatalf("fresh leaf validation issues = %v", res.Issues)
	}
	if _, err := svc.ValidateCertificate(ctx, "missing"); err == nil {
		t.Fatal("ValidateCertificate missing error = nil")
	}

	diff, err := svc.DiffCertificates(ctx, leaf.ID, root.ID)
	if err != nil {
		t.Fatalf("DiffCertificates: %v", err)
	}
	if diff.Name1 != leaf.CommonName || diff.Name2 != root.CommonName || len(diff.Diffs) == 0 {
		t.Fatalf("unexpected diff result: %+v", diff)
	}
	if _, err := svc.DiffCertificates(ctx, leaf.ID, "missing"); err == nil {
		t.Fatal("DiffCertificates missing error = nil")
	}

	for _, format := range []string{"", "pem", "pkcs7"} {
		artifact, err := svc.RenderCertificateChain(ctx, ExportRequest{ID: leaf.ID, Format: format})
		if err != nil {
			t.Fatalf("RenderCertificateChain(%q): %v", format, err)
		}
		if len(artifact.Content) == 0 || artifact.Mode != 0o600 {
			t.Fatalf("unexpected chain artifact for %q: %+v", format, artifact)
		}
	}
	trust, err := svc.RenderCertificateChain(ctx, ExportRequest{ID: leaf.ID, Format: "pem", TrustOnly: true})
	if err != nil {
		t.Fatalf("RenderCertificateChain trust-only: %v", err)
	}
	if len(trust.Content) == 0 {
		t.Fatal("trust-only chain is empty")
	}
	if _, err := svc.RenderCertificateChain(ctx, ExportRequest{ID: leaf.ID, Format: "jks"}); !pkgerr.IsKind(err, pkgerr.KindUnsupported) {
		t.Fatalf("unsupported chain format error = %v", err)
	}
	if _, err := svc.RenderCertificateChain(ctx, ExportRequest{ID: "missing"}); err == nil {
		t.Fatal("RenderCertificateChain missing error = nil")
	}

	if _, err := svc.RenderCertificate(ctx, ExportRequest{ID: leaf.ID, Format: "der"}); err != nil {
		t.Fatalf("RenderCertificate der: %v", err)
	}
	if _, err := svc.RenderCertificate(ctx, ExportRequest{ID: leaf.ID, Format: "bad"}); !pkgerr.IsKind(err, pkgerr.KindUnsupported) {
		t.Fatalf("unsupported cert format error = %v", err)
	}
	if _, err := svc.RenderCertificate(ctx, ExportRequest{ID: "missing"}); err == nil {
		t.Fatal("RenderCertificate missing error = nil")
	}
}

func TestCSRReadValidateDiffVerifyAndRender(t *testing.T) {
	svc, ctx := newIsolatedService(t, "api-csr")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	csr1, err := svc.GenerateCSRDetail(ctx, GenerateCSRRequest{
		Subject: pkix.Name{CommonName: "csr-one-" + suffix},
		SANs:    pki.SANs{DNSNames: []string{"one.example.test"}},
		KeyType: "ed25519",
	})
	if err != nil {
		t.Fatalf("GenerateCSRDetail: %v", err)
	}
	csr2, err := svc.GenerateCSRDetail(ctx, GenerateCSRRequest{
		Subject: pkix.Name{CommonName: "csr-two-" + suffix},
		KeyType: "ed25519",
	})
	if err != nil {
		t.Fatalf("GenerateCSRDetail 2: %v", err)
	}

	list, err := svc.ListCSRs(ctx, ListCSRsRequest{})
	if err != nil || len(list) < 2 {
		t.Fatalf("ListCSRs = %d, %v", len(list), err)
	}
	paged, err := svc.ListCSRs(ctx, ListCSRsRequest{Limit: 1, Offset: 0, Search: suffix})
	if err != nil || len(paged) != 1 {
		t.Fatalf("ListCSRs paged = %d, %v", len(paged), err)
	}

	if _, err := svc.GetParsedCSR(ctx, csr1.ID); err != nil {
		t.Fatalf("GetParsedCSR: %v", err)
	}
	if _, err := svc.GetParsedCSR(ctx, "missing"); err == nil {
		t.Fatal("GetParsedCSR missing error = nil")
	}

	verify, err := svc.VerifyCSR(ctx, csr1.ID)
	if err != nil {
		t.Fatalf("VerifyCSR: %v", err)
	}
	if len(verify.Issues) != 0 || verify.KeyDetail == "" {
		t.Fatalf("unexpected VerifyCSR result: %+v", verify)
	}
	if _, err := svc.VerifyCSR(ctx, "missing"); err == nil {
		t.Fatal("VerifyCSR missing error = nil")
	}

	validation, err := svc.ValidateCSR(ctx, csr1.ID)
	if err != nil {
		t.Fatalf("ValidateCSR: %v", err)
	}
	if len(validation.Issues) != 0 {
		t.Fatalf("fresh CSR validation issues = %v", validation.Issues)
	}
	if _, err := svc.ValidateCSR(ctx, "missing"); err == nil {
		t.Fatal("ValidateCSR missing error = nil")
	}

	diff, err := svc.DiffCSRs(ctx, csr1.ID, csr2.ID)
	if err != nil {
		t.Fatalf("DiffCSRs: %v", err)
	}
	if diff.Name1 != csr1.CommonName || len(diff.Diffs) == 0 {
		t.Fatalf("unexpected CSR diff: %+v", diff)
	}
	if _, err := svc.DiffCSRs(ctx, csr1.ID, "missing"); err == nil {
		t.Fatal("DiffCSRs missing error = nil")
	}

	for _, format := range []string{"", "pem", "der"} {
		artifact, err := svc.RenderCSR(ctx, ExportRequest{ID: csr1.ID, Format: format})
		if err != nil {
			t.Fatalf("RenderCSR(%q): %v", format, err)
		}
		if len(artifact.Content) == 0 {
			t.Fatalf("empty CSR artifact for %q", format)
		}
	}
	if _, err := svc.RenderCSR(ctx, ExportRequest{ID: csr1.ID, Format: "bad"}); !pkgerr.IsKind(err, pkgerr.KindUnsupported) {
		t.Fatalf("unsupported CSR format error = %v", err)
	}
	if _, err := svc.RenderCSR(ctx, ExportRequest{ID: "missing"}); err == nil {
		t.Fatal("RenderCSR missing error = nil")
	}
}

func TestCRLReadValidateDiffRenderAndEntries(t *testing.T) {
	svc, ctx := newIsolatedService(t, "api-crl")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)
	leaf, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Type:      pki.TypeLeaf,
		Subject:   pkix.Name{CommonName: "crl-leaf-" + suffix},
		IssuerID:  root.ID,
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyType:   "ed25519",
	})
	if err != nil {
		t.Fatal(err)
	}
	crl1, err := svc.GenerateCRL(ctx, GenerateCRLRequest{IssuerID: root.ID, TTL: "24h"})
	if err != nil {
		t.Fatalf("GenerateCRL: %v", err)
	}
	if err := svc.RevokeCertificate(ctx, leaf.ID, "key-compromise"); err != nil {
		t.Fatalf("RevokeCertificate: %v", err)
	}
	crl2, err := svc.GenerateCRL(ctx, GenerateCRLRequest{IssuerID: root.ID, TTL: "24h"})
	if err != nil {
		t.Fatalf("GenerateCRL 2: %v", err)
	}

	list, err := svc.ListCRLs(ctx, ListCRLsRequest{})
	if err != nil || len(list) < 2 {
		t.Fatalf("ListCRLs all = %d, %v", len(list), err)
	}
	byIssuer, err := svc.ListCRLs(ctx, ListCRLsRequest{IssuerID: root.ID})
	if err != nil || len(byIssuer) < 2 {
		t.Fatalf("ListCRLs issuer = %d, %v", len(byIssuer), err)
	}
	paged, err := svc.ListCRLs(ctx, ListCRLsRequest{IssuerID: root.ID, Limit: 1, Offset: 0})
	if err != nil || len(paged) != 1 {
		t.Fatalf("ListCRLs paged = %d, %v", len(paged), err)
	}

	entries, err := svc.ListCRLEntries(ctx, crl2.ID)
	if err != nil || len(entries) != 1 {
		t.Fatalf("ListCRLEntries = %d, %v", len(entries), err)
	}
	if _, err := svc.ListCRLEntries(ctx, "missing"); err == nil {
		t.Fatal("ListCRLEntries missing error = nil")
	}

	validation, err := svc.ValidateCRL(ctx, crl1.ID)
	if err != nil {
		t.Fatalf("ValidateCRL: %v", err)
	}
	if len(validation.Issues) != 0 {
		t.Fatalf("fresh CRL validation issues = %v", validation.Issues)
	}
	if _, err := svc.ValidateCRL(ctx, "missing"); err == nil {
		t.Fatal("ValidateCRL missing error = nil")
	}

	diff, err := svc.DiffCRLs(ctx, crl1.ID, crl2.ID)
	if err != nil {
		t.Fatalf("DiffCRLs: %v", err)
	}
	if len(diff.Diffs) == 0 {
		t.Fatal("expected CRL differences")
	}
	if _, err := svc.DiffCRLs(ctx, crl1.ID, "missing"); err == nil {
		t.Fatal("DiffCRLs missing error = nil")
	}

	for _, format := range []string{"", "pem", "der"} {
		artifact, err := svc.RenderCRL(ctx, ExportRequest{ID: crl1.ID, Format: format})
		if err != nil {
			t.Fatalf("RenderCRL(%q): %v", format, err)
		}
		if len(artifact.Content) == 0 {
			t.Fatalf("empty CRL artifact for %q", format)
		}
	}
	if _, err := svc.RenderCRL(ctx, ExportRequest{ID: crl1.ID, Format: "bad"}); !pkgerr.IsKind(err, pkgerr.KindUnsupported) {
		t.Fatalf("unsupported CRL format error = %v", err)
	}
	if _, err := svc.RenderCRL(ctx, ExportRequest{ID: "missing"}); err == nil {
		t.Fatal("RenderCRL missing error = nil")
	}
}

func TestSettingDetailAndRecordExport(t *testing.T) {
	svc, ctx := newIsolatedService(t, "api-settings")
	detail, err := svc.GetSettingDetail(ctx, "certificate.renewal_window_days")
	if err != nil {
		t.Fatalf("GetSettingDetail default: %v", err)
	}
	if !detail.IsDefault || detail.Value == "" {
		t.Fatalf("unexpected default detail: %+v", detail)
	}
	if _, err := svc.GetSettingDetail(ctx, "missing.key"); err == nil {
		t.Fatal("GetSettingDetail missing error = nil")
	}

	svc.RecordExport(ctx, AuditEntityCertificate, "cert-1", "pem")
	svc.RecordExport(ctx, AuditEntityType("UNKNOWN"), "x", "pem")
	events, err := svc.ListAuditEvents(ctx, 10, 0)
	if err != nil || len(events) == 0 {
		t.Fatalf("ListAuditEvents = %d, %v", len(events), err)
	}
	all, err := svc.ListAuditEvents(ctx, 0, 0)
	if err != nil || len(all) == 0 {
		t.Fatalf("ListAuditEvents all = %d, %v", len(all), err)
	}
}

func TestRenderCRLInvalidPEM(t *testing.T) {
	svc, ctx := newIsolatedService(t, "api-bad-pem")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)
	crl, err := svc.GenerateCRL(ctx, GenerateCRLRequest{IssuerID: root.ID, TTL: "24h"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.db.ExecContext(ctx, `UPDATE crls SET crl_pem = 'not pem' WHERE id = ?`, crl.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RenderCRL(ctx, ExportRequest{ID: crl.ID, Format: "der"}); err == nil {
		t.Fatal("RenderCRL invalid PEM error = nil")
	}
	if _, err := svc.GetParsedCRL(ctx, crl.ID); err == nil {
		t.Fatal("GetParsedCRL invalid PEM error = nil")
	}
	if _, err := svc.VerifyCRL(ctx, crl.ID); err == nil {
		t.Fatal("VerifyCRL invalid PEM error = nil")
	}
}
