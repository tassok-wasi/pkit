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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"testing"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/pki"
)

func TestDecodeGeneralizedTimeRoundTrip(t *testing.T) {
	want := time.Now().UTC().Truncate(time.Second)
	ext := []pkix.Extension{{
		Id:    asn1.ObjectIdentifier{2, 5, 29, 24},
		Value: encodeGeneralizedTime(want),
	}}
	got := parseInvalidityDate(ext)
	if !got.Valid || !got.Time.Equal(want) {
		t.Fatalf("parseInvalidityDate = %+v, want %s", got, want)
	}
}

func TestNameConstraintsInheritedAcrossChain(t *testing.T) {
	svc, ctx := newIsolatedService(t, "name-constraints-chain")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	constrained, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Type:                pki.TypeRootCA,
		Subject:             pkix.Name{CommonName: "Constrained Root " + suffix},
		NotBefore:           time.Now(),
		NotAfter:            time.Now().Add(168 * time.Hour),
		KeyType:             "ed25519",
		KeyUsages:           []string{"cert-sign", "crl-sign"},
		PermittedDNSDomains: []string{"example.com"},
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail constrained root: %v", err)
	}

	if _, err := svc.IssueCertificate(ctx, IssueRequest{
		Type:                pki.TypeIntermediate,
		Subject:             pkix.Name{CommonName: "Bad ICA " + suffix},
		NotBefore:           time.Now(),
		NotAfter:            time.Now().Add(72 * time.Hour),
		KeyType:             "ed25519",
		IssuerID:            constrained.ID,
		PermittedDNSDomains: []string{"evil.com"},
	}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("broader intermediate constraints err = %v, want validation", err)
	}

	ica, err := svc.IssueCertificateDetail(ctx, IssueRequest{
		Type:      pki.TypeIntermediate,
		Subject:   pkix.Name{CommonName: "Unconstrained ICA " + suffix},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(72 * time.Hour),
		KeyType:   "ed25519",
		IssuerID:  constrained.ID,
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail intermediate: %v", err)
	}
	if _, err := svc.IssueCertificate(ctx, IssueRequest{
		Type:      pki.TypeLeaf,
		Subject:   pkix.Name{CommonName: "outside.test"},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyType:   "ed25519",
		IssuerID:  ica.ID,
		SANs:      pki.SANs{DNSNames: []string{"outside.test"}},
	}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("leaf violating ancestor constraints err = %v, want validation", err)
	}
}

func TestCrossSignPreservesRootPathLen(t *testing.T) {
	svc, ctx := newIsolatedService(t, "cross-sign-pathlen")
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	rootB := issueTestRoot(t, svc, ctx, "B-"+suffix)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "External Root " + suffix},
		NotBefore:             time.Now().Add(-time.Hour).UTC(),
		NotAfter:              time.Now().Add(48 * time.Hour).UTC(),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	imported, err := svc.ImportCertificate(ctx, ImportCertificateRequest{CertificatePEM: string(pemBytes)})
	if err != nil {
		t.Fatalf("ImportCertificate: %v", err)
	}
	crossed, err := svc.CrossSignCertificate(ctx, CrossSignRequest{ID: imported.ID, IssuerID: rootB.ID, TTL: "24h"})
	if err != nil {
		t.Fatalf("CrossSignCertificate: %v", err)
	}
	parsed, err := svc.GetParsedCertificate(ctx, crossed.ID)
	if err != nil {
		t.Fatalf("GetParsedCertificate: %v", err)
	}
	if !parsed.MaxPathLenZero || parsed.MaxPathLen != 0 {
		t.Fatalf("cross-signed root path length = %d (zero=%v), want 0 (zero=true)", parsed.MaxPathLen, parsed.MaxPathLenZero)
	}
}
