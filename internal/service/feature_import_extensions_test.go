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
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/tassok-wasi/pkit/internal/crypto"
	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/pki"
)

func TestImportKeyCertificateAndCRL(t *testing.T) {
	svc, ctx := newIsolatedService(t, "import-feature")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	// Generate an external self-signed CA entirely outside the service.
	extKeyPair, err := pki.GetKey(pki.ED25519)
	if err != nil {
		t.Fatalf("pki.GetKey: %v", err)
	}
	extCert, err := pki.IssueCertificate(pki.CertOptions{
		Type:       pki.TypeRootCA,
		Subject:    pkix.Name{CommonName: "External Root " + suffix},
		TTLInHours: 24,
		KeyPair:    extKeyPair,
	})
	if err != nil {
		t.Fatalf("external IssueCertificate: %v", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(extKeyPair.PrivateKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: extCert.Raw})

	keyDetail, err := svc.ImportKeyDetail(ctx, ImportKeyRequest{Name: "external-key-" + suffix, PrivateKeyPEM: string(keyPEM)})
	if err != nil {
		t.Fatalf("ImportKeyDetail: %v", err)
	}
	if keyDetail.Algorithm != "ed25519" || !keyDetail.HasPrivateKey {
		t.Fatalf("imported key detail = %+v", keyDetail)
	}
	if _, _, err := svc.GetParsedKey(ctx, keyDetail.ID); err != nil {
		t.Fatalf("GetParsedKey imported: %v", err)
	}
	if err := svc.VerifyKey(ctx, keyDetail.ID); err != nil {
		t.Fatalf("VerifyKey imported: %v", err)
	}
	if _, err := svc.ImportKey(ctx, ImportKeyRequest{Name: "external-key-" + suffix, PrivateKeyPEM: string(keyPEM)}); !pkgerr.IsKind(err, pkgerr.KindConflict) {
		t.Fatalf("duplicate key import err = %v, want conflict", err)
	}
	if _, err := svc.ImportKey(ctx, ImportKeyRequest{Name: "bad-" + suffix, PrivateKeyPEM: "not pem"}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("invalid key import err = %v, want validation", err)
	}

	certDetail, err := svc.ImportCertificateDetail(ctx, ImportCertificateRequest{
		CertificatePEM: string(certPEM),
		KeyID:          keyDetail.ID,
	})
	if err != nil {
		t.Fatalf("ImportCertificateDetail: %v", err)
	}
	if certDetail.Type != "CA" || !certDetail.IsCA || certDetail.CommonName != "External Root "+suffix {
		t.Fatalf("imported cert detail = %+v", certDetail)
	}
	if _, err := svc.ImportCertificate(ctx, ImportCertificateRequest{CertificatePEM: string(certPEM)}); !pkgerr.IsKind(err, pkgerr.KindConflict) {
		t.Fatalf("duplicate certificate import err = %v, want conflict", err)
	}

	// Build an external expired CRL signed by the imported CA key.
	extSigner, ok := extKeyPair.PrivateKey.(stdcrypto.Signer)
	if !ok {
		t.Fatal("external key is not a crypto.Signer")
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(7),
		ThisUpdate: time.Now().Add(-2 * time.Hour),
		NextUpdate: time.Now().Add(-1 * time.Hour),
		RevokedCertificates: []pkix.RevokedCertificate{
			{SerialNumber: big.NewInt(42), RevocationTime: time.Now().Add(-90 * time.Minute)},
		},
	}, extCert, extSigner)
	if err != nil {
		t.Fatalf("CreateRevocationList: %v", err)
	}
	crlPEM := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER})
	crlDetail, err := svc.ImportCRLDetail(ctx, ImportCRLRequest{CRLPEM: string(crlPEM), IssuerID: certDetail.ID})
	if err != nil {
		t.Fatalf("ImportCRLDetail: %v", err)
	}
	if crlDetail.CRLNumber != 7 || len(crlDetail.Entries) != 1 || crlDetail.Entries[0].SerialNumber != "2a" {
		t.Fatalf("imported CRL detail = %+v", crlDetail)
	}
	if _, err := svc.VerifyCRL(ctx, crlDetail.ID); err != nil {
		t.Fatalf("VerifyCRL imported: %v", err)
	}
	if _, err := svc.ImportCRL(ctx, ImportCRLRequest{CRLPEM: string(crlPEM), IssuerID: certDetail.ID}); !pkgerr.IsKind(err, pkgerr.KindConflict) {
		t.Fatalf("duplicate CRL import err = %v, want conflict", err)
	}
}

func TestExportEncryptedKeyAndReimport(t *testing.T) {
	svc, ctx := newIsolatedService(t, "encrypted-export")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	key, err := svc.GenerateKeyDetail(ctx, GenerateKeyRequest{Name: "enc-export-" + suffix, KeyType: "ed25519"})
	if err != nil {
		t.Fatalf("GenerateKeyDetail: %v", err)
	}

	privPEM, pubPEM, err := svc.RenderKey(ctx, ExportKeyRequest{
		ID:         key.ID,
		Format:     "pem",
		Encrypted:  true,
		Passphrase: "export-secret",
	})
	if err != nil {
		t.Fatalf("RenderKey encrypted pem: %v", err)
	}
	if privPEM.Format != "pem" || !strings.Contains(string(privPEM.Content), "-----BEGIN ENCRYPTED PRIVATE KEY-----") {
		t.Fatalf("unexpected encrypted PEM artifact: format=%s content=%s", privPEM.Format, privPEM.Content)
	}
	if !strings.Contains(pubPEM.Filename, "_public_key") {
		t.Fatalf("unexpected public artifact filename %q", pubPEM.Filename)
	}

	// Re-import the passphrase-encrypted key into the keystore.
	reimported, err := svc.ImportKeyDetail(ctx, ImportKeyRequest{
		Name:          "enc-reimport-" + suffix,
		PrivateKeyPEM: string(privPEM.Content),
		Passphrase:    "export-secret",
	})
	if err != nil {
		t.Fatalf("ImportKeyDetail encrypted: %v", err)
	}
	if reimported.PublicKeyFingerprint != key.PublicKeyFingerprint {
		t.Fatalf("reimported fingerprint %s != original %s", reimported.PublicKeyFingerprint, key.PublicKeyFingerprint)
	}
	if _, err := svc.ImportKey(ctx, ImportKeyRequest{
		Name:          "enc-wrong-pass-" + suffix,
		PrivateKeyPEM: string(privPEM.Content),
		Passphrase:    "wrong",
	}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("wrong passphrase import err = %v, want validation", err)
	}
	if _, err := svc.ImportKey(ctx, ImportKeyRequest{
		Name:          "enc-no-pass-" + suffix,
		PrivateKeyPEM: string(privPEM.Content),
	}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("missing passphrase import err = %v, want validation", err)
	}

	// DER encrypted export decrypts with the standard helper.
	privDER, _, err := svc.RenderKey(ctx, ExportKeyRequest{
		ID:         key.ID,
		Format:     "der",
		Encrypted:  true,
		Passphrase: "der-secret",
	})
	if err != nil {
		t.Fatalf("RenderKey encrypted der: %v", err)
	}
	if _, err := crypto.DecryptPKCS8PrivateKeyDER(privDER.Content, "der-secret"); err != nil {
		t.Fatalf("decrypt exported DER: %v", err)
	}

	if _, _, err := svc.RenderKey(ctx, ExportKeyRequest{ID: key.ID, Encrypted: true}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("encrypted export without passphrase err = %v, want validation", err)
	}
}

func TestCDPAndAIAExtensionsIssuanceAndTemplates(t *testing.T) {
	svc, ctx := newIsolatedService(t, "extensions")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)

	cdp := "https://pki.example.test/ca.crl"
	ocsp := "https://ocsp.example.test"
	caIssuer := "https://pki.example.test/ca.crt"
	leaf, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Type:                  pki.TypeLeaf,
		Subject:               pkix.Name{CommonName: "ext-leaf-" + suffix + ".example.test"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyType:               "ed25519",
		IssuerID:              root.ID,
		KeyUsages:             []string{"digital-signature"},
		ExtKeyUsages:          []string{"server-auth"},
		CRLDistributionPoints: []string{cdp},
		OCSPURLs:              []string{ocsp},
		CAIssuerURLs:          []string{caIssuer},
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail with extensions: %v", err)
	}
	assertExtensionURLs(t, leaf, []string{cdp}, []string{ocsp}, []string{caIssuer})

	if _, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Type:                  pki.TypeLeaf,
		Subject:               pkix.Name{CommonName: "bad-ext-" + suffix + ".example.test"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyType:               "ed25519",
		IssuerID:              root.ID,
		KeyUsages:             []string{"digital-signature"},
		CRLDistributionPoints: []string{"ftp://invalid.example.test/ca.crl"},
	}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("invalid CDP URL err = %v, want validation", err)
	}

	tpl, err := svc.CreateCertificateTemplateDetail(ctx, CertificateTemplateRequest{
		Name:                  "ext-template-" + suffix,
		CertType:              "LEAF",
		ValidityHours:         24,
		KeyUsage:              "digital-signature",
		ExtendedKeyUsage:      "server-auth",
		CRLDistributionPoints: cdp,
		OCSPURLs:              ocsp,
		CAIssuerURLs:          caIssuer,
	})
	if err != nil {
		t.Fatalf("CreateCertificateTemplateDetail: %v", err)
	}
	if tpl.CRLDistributionPoints != cdp || tpl.OCSPURLs != ocsp || tpl.CAIssuerURLs != caIssuer {
		t.Fatalf("template URL fields = %+v", tpl)
	}
	templated, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Type:       pki.TypeLeaf,
		Subject:    pkix.Name{CommonName: "tpl-ext-" + suffix + ".example.test"},
		KeyType:    "ed25519",
		IssuerID:   root.ID,
		TemplateID: tpl.ID,
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail template: %v", err)
	}
	assertExtensionURLs(t, templated, []string{cdp}, []string{ocsp}, []string{caIssuer})

	rotated, err := svc.RotateCertificateDetail(ctx, RotateRequest{ID: templated.ID, IssuerID: root.ID})
	if err != nil {
		t.Fatalf("RotateCertificateDetail: %v", err)
	}
	assertExtensionURLs(t, rotated, []string{cdp}, []string{ocsp}, []string{caIssuer})
}

func assertExtensionURLs(t *testing.T, detail CertificateDetail, wantCDP, wantOCSP, wantCAIssuer []string) {
	t.Helper()
	assertList := func(name string, got, want []string) {
		if len(got) != len(want) {
			t.Fatalf("%s = %v, want %v", name, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s = %v, want %v", name, got, want)
			}
		}
	}
	assertList("CRLDistributionPoints", detail.CRLDistributionPoints, wantCDP)
	assertList("OCSPURLs", detail.OCSPURLs, wantOCSP)
	assertList("CAIssuerURLs", detail.CAIssuerURLs, wantCAIssuer)
}
