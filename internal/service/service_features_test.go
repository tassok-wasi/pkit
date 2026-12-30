// Copyright 2026 Tassok Imam Wasi
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package service

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/export"
	"github.com/tassok-wasi/pkit/internal/pki"
)

func TestServiceTypedErrors(t *testing.T) {
	svc := New(testDB, testQuerier)

	if _, err := svc.GetKey(testCtx, "does-not-exist"); !pkgerr.IsKind(err, pkgerr.KindNotFound) {
		t.Fatalf("GetKey missing error kind = %v, want not_found (err=%v)", err, err)
	}
	if _, err := svc.GenerateKey(testCtx, GenerateKeyRequest{Name: "  ", KeyType: "ed25519"}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("GenerateKey empty name error kind = %v, want validation (err=%v)", err, err)
	}

	name := "dup-key-" + t.Name()
	key, err := svc.GenerateKey(testCtx, GenerateKeyRequest{Name: name, KeyType: "ed25519"})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := svc.GenerateKey(testCtx, GenerateKeyRequest{Name: name, KeyType: "ed25519"}); !pkgerr.IsKind(err, pkgerr.KindConflict) {
		t.Fatalf("duplicate key error kind = %v, want conflict (err=%v)", err, err)
	}

	rootCert, err := svc.IssueCertificate(testCtx, IssueRequest{
		Type:      pki.TypeRootCA,
		Subject:   pkix.Name{CommonName: "Error Kind Root " + t.Name()},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyID:     key.ID,
		KeyUsages: []string{"cert-sign", "crl-sign"},
	})
	if err != nil {
		t.Fatalf("IssueCertificate: %v", err)
	}
	// Key in use must map FK failures to in_use.
	if err := svc.DeleteKey(testCtx, key.ID); !pkgerr.IsKind(err, pkgerr.KindInUse) {
		t.Fatalf("DeleteKey in-use error kind = %v, want in_use (err=%v)", err, err)
	}
	_ = rootCert
}

func TestExternalCSRImportRejectAndSign(t *testing.T) {
	svc := New(testDB, testQuerier)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	rootCert, err := svc.IssueCertificate(testCtx, IssueRequest{
		Type:      pki.TypeRootCA,
		Subject:   pkix.Name{CommonName: "External CSR Root " + suffix},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyType:   "ed25519",
		KeyUsages: []string{"cert-sign", "crl-sign"},
	})
	if err != nil {
		t.Fatalf("issue root: %v", err)
	}

	// External key pair + CSR (no local key).
	extKey, err := pki.GetKey(pki.ED25519)
	if err != nil {
		t.Fatalf("external key: %v", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "external.example.test " + suffix},
		DNSNames: []string{"external.example.test"},
	}, extKey.PrivateKey)
	if err != nil {
		t.Fatalf("create csr: %v", err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))

	imported, err := svc.ImportCSR(testCtx, csrPEM)
	if err != nil {
		t.Fatalf("ImportCSR: %v", err)
	}
	if imported.KeyID.Valid {
		t.Fatalf("imported CSR key_id = %q, want NULL", imported.KeyID.String)
	}
	sans, err := svc.ListCSRSANs(testCtx, imported.ID)
	if err != nil || len(sans) != 1 || sans[0].Value != "external.example.test" {
		t.Fatalf("ListCSRSANs = %+v, err=%v", sans, err)
	}

	// Reject a second imported CSR.
	rejected, err := svc.ImportCSR(testCtx, csrPEM)
	if err != nil {
		t.Fatalf("ImportCSR second: %v", err)
	}
	if err := svc.RejectCSR(testCtx, rejected.ID, "not needed"); err != nil {
		t.Fatalf("RejectCSR: %v", err)
	}
	if err := svc.RejectCSR(testCtx, rejected.ID, "again"); !pkgerr.IsKind(err, pkgerr.KindConflict) {
		t.Fatalf("second RejectCSR error kind = %v, want conflict (err=%v)", err, err)
	}

	// Sign the external CSR; resulting cert has no local key_id and carries SANs.
	cert, err := svc.SignCSR(testCtx, SignCSRRequest{
		ID:           imported.ID,
		Type:         "LEAF",
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(12 * time.Hour),
		KeyUsages:    []string{"digital-signature"},
		ExtKeyUsages: []string{"server-auth"},
		IssuerID:     rootCert.ID,
	})
	if err != nil {
		t.Fatalf("SignCSR external: %v", err)
	}
	if cert.KeyID.Valid {
		t.Fatalf("signed external cert key_id = %q, want NULL", cert.KeyID.String)
	}
	certSANs, err := svc.ListCertificateSANs(testCtx, cert.ID)
	if err != nil || len(certSANs) != 1 || certSANs[0].Value != "external.example.test" {
		t.Fatalf("ListCertificateSANs = %+v, err=%v", certSANs, err)
	}

	// Verify chain and ensure it resolves issuer_id deterministically.
	if _, err := svc.VerifyCertificateChain(testCtx, cert.ID); err != nil {
		t.Fatalf("VerifyCertificateChain: %v", err)
	}
}

func TestCertificateSearchAndBundleDefaultFormat(t *testing.T) {
	svc := New(testDB, testQuerier)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	rootCert, err := svc.IssueCertificate(testCtx, IssueRequest{
		Type:      pki.TypeRootCA,
		Subject:   pkix.Name{CommonName: "Feature Root " + suffix},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyType:   "ed25519",
		KeyUsages: []string{"cert-sign", "crl-sign"},
	})
	if err != nil {
		t.Fatalf("issue root: %v", err)
	}
	leafCN := "searchable-" + suffix + ".example.test"
	leafCert, err := svc.IssueCertificate(testCtx, IssueRequest{
		Type:         pki.TypeLeaf,
		Subject:      pkix.Name{CommonName: leafCN},
		SANs:         pki.SANs{DNSNames: []string{leafCN}},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(12 * time.Hour),
		KeyType:      "ed25519",
		IssuerID:     rootCert.ID,
		KeyUsages:    []string{"digital-signature"},
		ExtKeyUsages: []string{"server-auth"},
	})
	if err != nil {
		t.Fatalf("issue leaf: %v", err)
	}

	matches, err := svc.ListCertificates(testCtx, ListCertificatesRequest{Search: leafCN})
	if err != nil {
		t.Fatalf("ListCertificates search: %v", err)
	}
	found := false
	for _, m := range matches {
		if m.ID == leafCert.ID {
			found = true
			if m.KeyAlgorithm != "Ed25519" || m.NotAfter.IsZero() || m.IssuerID != rootCert.ID {
				t.Fatalf("unexpected summary: %+v", m)
			}
		}
	}
	if !found {
		t.Fatalf("search did not find leaf certificate %s", leafCert.ID)
	}

	// Default bundle format must be PKCS#12, not PEM with a .p12 extension.
	artifact, err := svc.RenderCertificateBundle(testCtx, ExportBundleRequest{
		ID:         leafCert.ID,
		Format:     "",
		PassPhrase: "test-pass",
	})
	if err != nil {
		t.Fatalf("RenderCertificateBundle: %v", err)
	}
	if !strings.HasSuffix(artifact.Filename, ".p12") {
		t.Fatalf("bundle filename = %s, want .p12 suffix", artifact.Filename)
	}
	if strings.HasPrefix(string(artifact.Content), "-----BEGIN") {
		t.Fatal("default bundle export produced PEM content instead of PKCS#12")
	}
	outPath := filepath.Join(t.TempDir(), artifact.Filename)
	if err := export.Write(outPath, artifact); err != nil {
		t.Fatalf("write bundle artifact: %v", err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	if len(data) != len(artifact.Content) {
		t.Fatal("written bundle size mismatch")
	}
}

func TestSettingsAndTemplates(t *testing.T) {
	svc := New(testDB, testQuerier)

	if _, err := svc.SetSetting(testCtx, "ui.theme", "dark"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	value, err := svc.GetSetting(testCtx, "ui.theme")
	if err != nil || value != "dark" {
		t.Fatalf("GetSetting = %q, err=%v", value, err)
	}
	if err := svc.DeleteSetting(testCtx, "ui.theme"); err != nil {
		t.Fatalf("DeleteSetting: %v", err)
	}

	pathLen := 0
	req := CertificateTemplateRequest{
		Name:             "TLS Server " + t.Name(),
		Description:      "server auth",
		CertType:         "LEAF",
		KeyAlgorithm:     "ecdsa-256",
		KeyUsage:         "digital-signature,key-encipherment",
		ExtendedKeyUsage: "server-auth",
		ValidityHours:    24,
		PathLength:       &pathLen,
		IsCA:             false,
	}
	tpl, err := svc.CreateCertificateTemplate(testCtx, req)
	if err != nil {
		t.Fatalf("CreateCertificateTemplate: %v", err)
	}
	req.Description = "updated"
	updated, err := svc.UpdateCertificateTemplate(testCtx, tpl.ID, req)
	if err != nil || updated.Description.String != "updated" {
		t.Fatalf("UpdateCertificateTemplate = %+v, err=%v", updated, err)
	}
	list, err := svc.ListCertificateTemplates(testCtx)
	if err != nil || len(list) == 0 {
		t.Fatalf("ListCertificateTemplates len=%d err=%v", len(list), err)
	}
	if err := svc.DeleteCertificateTemplate(testCtx, tpl.ID); err != nil {
		t.Fatalf("DeleteCertificateTemplate: %v", err)
	}

	events, err := svc.ListAuditEvents(testCtx, 20, 0)
	if err != nil || len(events) == 0 {
		t.Fatalf("ListAuditEvents len=%d err=%v", len(events), err)
	}
	// Ensure audit detail JSON was stored as valid JSON.
	if len(events) > 0 && events[0].Details.Valid && !strings.HasPrefix(events[0].Details.String, "{") {
		t.Fatalf("unexpected audit details: %q", events[0].Details.String)
	}
}
