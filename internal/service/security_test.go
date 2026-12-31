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
	"testing"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
)

func TestTransactionRollbackOnSANFailure(t *testing.T) {
	svc, ctx := newIsolatedService(t, "rollback-hardening")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)

	if _, err := svc.db.ExecContext(ctx, `CREATE TRIGGER fail_san_insert BEFORE INSERT ON certificate_sans
		BEGIN SELECT RAISE(ABORT, 'forced SAN failure'); END;`); err != nil {
		t.Fatalf("create failure trigger: %v", err)
	}

	keyCountBefore, err := svc.QueryKeys(ctx, ListKeysRequest{})
	if err != nil {
		t.Fatalf("QueryKeys before: %v", err)
	}
	cn := "rollback-" + suffix + ".example.test"
	if _, err := svc.IssueCertificate(ctx, IssueRequest{
		Type:         pki.TypeLeaf,
		Subject:      pkix.Name{CommonName: cn},
		SANs:         pki.SANs{DNSNames: []string{cn}},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(1 * time.Hour),
		KeyType:      "ed25519",
		IssuerID:     root.ID,
		KeyUsages:    []string{"digital-signature"},
		ExtKeyUsages: []string{"server-auth"},
	}); err == nil {
		t.Fatal("expected certificate issuance to fail when SAN insert is aborted")
	}

	page, err := svc.QueryCertificates(ctx, ListCertificatesRequest{Search: cn})
	if err != nil || page.Total != 0 {
		t.Fatalf("certificate was not rolled back: %+v, err=%v", page, err)
	}
	keyCountAfter, err := svc.QueryKeys(ctx, ListKeysRequest{})
	if err != nil || keyCountAfter.Total != keyCountBefore.Total {
		t.Fatalf("auto key was not rolled back: before=%d after=%d err=%v", keyCountBefore.Total, keyCountAfter.Total, err)
	}
}

func TestExpiredCRLRejectedByChainVerification(t *testing.T) {
	svc, ctx := newIsolatedService(t, "expired-crl-hardening")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)
	leaf := issueTestLeaf(t, svc, ctx, root.ID, "crl-check-"+suffix+".example.test", "2h")

	crl, err := svc.GenerateCRLDetail(ctx, GenerateCRLRequest{IssuerID: root.ID, TTL: "1h"})
	if err != nil {
		t.Fatalf("GenerateCRLDetail: %v", err)
	}
	if _, err := svc.VerifyCertificateChain(ctx, leaf.ID); err != nil {
		t.Fatalf("VerifyCertificateChain with fresh CRL: %v", err)
	}
	rootCert, err := svc.GetParsedCertificate(ctx, root.ID)
	if err != nil {
		t.Fatalf("GetParsedCertificate root: %v", err)
	}
	rootKey, _, err := svc.GetParsedKey(ctx, root.KeyID)
	if err != nil {
		t.Fatalf("GetParsedKey root: %v", err)
	}
	past := time.Now().UTC().Add(-2 * time.Hour)
	signer, ok := rootKey.(stdcrypto.Signer)
	if !ok {
		t.Fatalf("root key is not a signer: %T", rootKey)
	}
	expiredCRL, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(crl.CRLNumber + 1),
		ThisUpdate: past,
		NextUpdate: past.Add(time.Hour),
	}, rootCert, signer)
	if err != nil {
		t.Fatalf("create expired CRL: %v", err)
	}
	crlPEM := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: expiredCRL})
	if _, err := svc.q.CreateCRL(ctx, sqlc.CreateCRLParams{
		Name:       fmt.Sprintf("expired-crl-%s", suffix),
		CrlNumber:  crl.CRLNumber + 1,
		IssuerID:   root.ID,
		ThisUpdate: past,
		NextUpdate: past.Add(time.Hour),
		CrlPem:     string(crlPEM),
	}); err != nil {
		t.Fatalf("insert expired CRL: %v", err)
	}
	if _, err := svc.VerifyCertificateChain(ctx, leaf.ID); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("VerifyCertificateChain expired CRL kind error = %v, want validation", err)
	}
}

func TestDoubleSignAndDoubleRevokeAreConflicts(t *testing.T) {
	svc, ctx := newIsolatedService(t, "race-hardening")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueTestRoot(t, svc, ctx, suffix)

	csr, err := svc.GenerateCSRDetail(ctx, GenerateCSRRequest{
		Subject: pkix.Name{CommonName: "double-sign-" + suffix},
		KeyType: "ed25519",
	})
	if err != nil {
		t.Fatalf("GenerateCSRDetail: %v", err)
	}
	signReq := SignCSRRequest{
		ID:           csr.ID,
		Type:         "LEAF",
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(1 * time.Hour),
		KeyUsages:    []string{"digital-signature"},
		ExtKeyUsages: []string{"server-auth"},
		IssuerID:     root.ID,
	}
	cert, err := svc.SignCSRDetail(ctx, signReq)
	if err != nil {
		t.Fatalf("first SignCSRDetail: %v", err)
	}
	if _, err := svc.SignCSRDetail(ctx, signReq); !pkgerr.IsKind(err, pkgerr.KindConflict) {
		t.Fatalf("second SignCSRDetail kind error = %v, want conflict", err)
	}
	if err := svc.RevokeCertificate(ctx, cert.ID, "key-compromise"); err != nil {
		t.Fatalf("first RevokeCertificate: %v", err)
	}
	if err := svc.RevokeCertificate(ctx, cert.ID, "key-compromise"); !pkgerr.IsKind(err, pkgerr.KindConflict) {
		t.Fatalf("second RevokeCertificate kind error = %v, want conflict", err)
	}
}
