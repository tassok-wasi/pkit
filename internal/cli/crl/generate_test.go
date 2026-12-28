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

package crl

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/tassok-wasi/pkit/internal/crypto"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/service"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
)

func TestGenerateCmd_Run(t *testing.T) {
	// Seed Issuer CA Key and Certificate
	kp, err := pki.GetKey(pki.ED25519)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	privPem, pubPem, _ := crypto.ReturnPrivPubPem(kp.PrivateKey, kp.PublicKey)

	dbKey, err := testQuerier.CreateKeyPair(testCtx, sqlc.CreateKeyPairParams{
		Name:          "crl-gen-issuer-key",
		Algorithm:     "ed25519",
		PrivateKeyPem: string(privPem),
		PublicKeyPem:  string(pubPem),
	})
	if err != nil {
		t.Fatalf("failed to seed key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7001),
		Subject:               pkix.Name{CommonName: "CRL Gen Issuer CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(87600 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, kp.PublicKey, kp.PrivateKey)
	pem, _ := crypto.EncodeToPem(der, "CERTIFICATE")

	dbIssuerCert, err := testQuerier.CreateCertificate(testCtx, sqlc.CreateCertificateParams{
		SerialNumber:   "7001",
		CommonName:     "CRL Gen Issuer CA",
		Type:           "CA",
		KeyID:          sql.NullString{String: dbKey.ID, Valid: true},
		Skid:           "crl-gen-skid",
		Akid:           "crl-gen-akid",
		Status:         "ACTIVE",
		NotBefore:      tmpl.NotBefore,
		NotAfter:       tmpl.NotAfter,
		CertificatePem: string(pem),
	})
	if err != nil {
		t.Fatalf("failed to seed issuer cert: %v", err)
	}

	// Seed a Revoked Certificate belonging to this Issuer
	_, err = testQuerier.CreateCertificate(testCtx, sqlc.CreateCertificateParams{
		SerialNumber:       "7002",
		CommonName:         "Revoked Leaf Cert",
		Type:               "LEAF",
		KeyID:              sql.NullString{String: dbKey.ID, Valid: true},
		IssuerSerialNumber: sql.NullString{String: "7001", Valid: true},
		Skid:               "rev-skid",
		Akid:               "crl-gen-skid",
		Status:             "REVOKED",
		IsRevoked:          sql.NullInt64{Int64: 1, Valid: true},
		RevocationTime:     sql.NullTime{Time: time.Now(), Valid: true},
		NotBefore:          tmpl.NotBefore,
		NotAfter:           tmpl.NotAfter,
		CertificatePem:     string(pem),
	})
	if err != nil {
		t.Fatalf("failed to seed revoked cert: %v", err)
	}

	// Seed an Issuer CA that has no revoked certs
	dbCleanIssuer, _ := testQuerier.CreateCertificate(testCtx, sqlc.CreateCertificateParams{
		SerialNumber:   "7003",
		CommonName:     "Clean Issuer CA",
		Type:           "CA",
		KeyID:          sql.NullString{String: dbKey.ID, Valid: true},
		Skid:           "clean-skid",
		Akid:           "clean-akid",
		Status:         "ACTIVE",
		NotBefore:      tmpl.NotBefore,
		NotAfter:       tmpl.NotAfter,
		CertificatePem: string(pem),
	})

	tests := []struct {
		name    string
		cmd     GenerateCmd
		wantErr bool
	}{
		{
			name: "successfully generate CRL for issuer with revoked certs",
			cmd: GenerateCmd{
				IssuerID: dbIssuerCert.ID,
				TTL:      "168h",
			},
			wantErr: false,
		},
		{
			name: "empty CRL for issuer with no revoked certificates succeeds",
			cmd: GenerateCmd{
				IssuerID: dbCleanIssuer.ID,
				TTL:      "168h",
			},
			wantErr: false,
		},
		{
			name: "invalid TTL string returns error",
			cmd: GenerateCmd{
				IssuerID: dbIssuerCert.ID,
				TTL:      "invalid_ttl",
			},
			wantErr: true,
		},
		{
			name: "non-existent issuer ID returns error",
			cmd: GenerateCmd{
				IssuerID: "999999",
				TTL:      "168h",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cmd.Run(testCtx, testSvc)
			if (err != nil) != tt.wantErr {
				t.Fatalf("GenerateCmd.Run() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestGenerateCRL_CrossAlgorithmAndRepeatedName(t *testing.T) {
	rsaKp, err := pki.GetKey(pki.RSA_2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	rsaPriv, rsaPub, _ := crypto.ReturnPrivPubPem(rsaKp.PrivateKey, rsaKp.PublicKey)
	dbRsaKey, err := testQuerier.CreateKeyPair(testCtx, sqlc.CreateKeyPairParams{
		Name:          "cross-issuer-rsa-key",
		Algorithm:     "rsa-2048",
		PrivateKeyPem: string(rsaPriv),
		PublicKeyPem:  string(rsaPub),
	})
	if err != nil {
		t.Fatalf("failed to seed RSA key: %v", err)
	}

	rootSerial := time.Now().UnixNano()
	rootSerialStr := fmt.Sprintf("%x", rootSerial)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(rootSerial),
		Subject:               pkix.Name{CommonName: "Cross Algorithm Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(8760 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	derRoot, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rsaKp.PublicKey, rsaKp.PrivateKey)
	pemRoot, _ := crypto.EncodeToPem(derRoot, "CERTIFICATE")
	if _, err := testQuerier.CreateCertificate(testCtx, sqlc.CreateCertificateParams{
		SerialNumber:   rootSerialStr,
		CommonName:     "Cross Algorithm Root CA",
		Type:           "CA",
		KeyID:          sql.NullString{String: dbRsaKey.ID, Valid: true},
		Skid:           "cross-root-skid",
		Akid:           "cross-root-skid",
		Status:         "ACTIVE",
		NotBefore:      rootTmpl.NotBefore,
		NotAfter:       rootTmpl.NotAfter,
		CertificatePem: string(pemRoot),
	}); err != nil {
		t.Fatalf("failed to seed root cert: %v", err)
	}

	edKp, _ := pki.GetKey(pki.ED25519)
	edPriv, edPub, _ := crypto.ReturnPrivPubPem(edKp.PrivateKey, edKp.PublicKey)
	dbEdKey, err := testQuerier.CreateKeyPair(testCtx, sqlc.CreateKeyPairParams{
		Name:          "cross-issuer-ed25519-key",
		Algorithm:     "ed25519",
		PrivateKeyPem: string(edPriv),
		PublicKeyPem:  string(edPub),
	})
	if err != nil {
		t.Fatalf("failed to seed Ed25519 key: %v", err)
	}

	interSerial := rootSerial + 1
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(interSerial),
		Subject:               pkix.Name{CommonName: "Cross Algorithm Intermediate CA"},
		Issuer:                rootTmpl.Subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(4380 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte("cross-inter-skid"),
	}
	derInter, err := x509.CreateCertificate(rand.Reader, interTmpl, rootTmpl, edKp.PublicKey, rsaKp.PrivateKey)
	if err != nil {
		t.Fatalf("failed to create intermediate: %v", err)
	}
	pemInter, _ := crypto.EncodeToPem(derInter, "CERTIFICATE")
	dbInterCert, err := testQuerier.CreateCertificate(testCtx, sqlc.CreateCertificateParams{
		SerialNumber:       fmt.Sprintf("%x", interSerial),
		CommonName:         "Cross Algorithm Intermediate CA",
		Type:               "INTERMEDIATE",
		KeyID:              sql.NullString{String: dbEdKey.ID, Valid: true},
		IssuerSerialNumber: sql.NullString{String: rootSerialStr, Valid: true},
		Skid:               "cross-inter-skid",
		Akid:               "cross-root-skid",
		Status:             "ACTIVE",
		NotBefore:          interTmpl.NotBefore,
		NotAfter:           interTmpl.NotAfter,
		CertificatePem:     string(pemInter),
	})
	if err != nil {
		t.Fatalf("failed to seed intermediate cert: %v", err)
	}

	for i := 1; i <= 2; i++ {
		if _, err := testSvc.GenerateCRL(testCtx, service.GenerateCRLRequest{
			IssuerID: dbInterCert.ID,
			TTL:      "24h",
		}); err != nil {
			t.Fatalf("CRL generation %d failed: %v", i, err)
		}
	}
}
