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
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tassok-wasi/pkit/internal/pki"
)

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(data)
}

func assertNoSecretPEM(t *testing.T, name string, value any, forbidden ...string) {
	t.Helper()
	encoded := mustJSON(t, value)
	for _, marker := range forbidden {
		if strings.Contains(encoded, marker) {
			t.Fatalf("%s DTO JSON unexpectedly contains %q: %s", name, marker, encoded)
		}
	}
}

func TestGUIDTOsAvoidSecretAndHeavyPEM(t *testing.T) {
	svc := New(testDB, testQuerier)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	keyDetail, err := svc.GenerateKeyDetail(testCtx, GenerateKeyRequest{
		KeyType: "ed25519",
		Name:    "dto-key-" + suffix,
	})
	if err != nil {
		t.Fatalf("GenerateKeyDetail: %v", err)
	}
	if !keyDetail.HasPrivateKey || keyDetail.PublicKeyPEM == "" {
		t.Fatalf("unexpected key detail: %+v", keyDetail)
	}
	assertNoSecretPEM(t, "KeyDetail", keyDetail, "PRIVATE KEY", "PKIT ENCRYPTED", "private_key_pem")

	rootDetail, err := svc.IssueCertificateDetail(testCtx, IssueRequest{
		Type:      pki.TypeRootCA,
		Subject:   pkix.Name{CommonName: "DTO Root " + suffix},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyID:     keyDetail.ID,
		KeyUsages: []string{"cert-sign", "crl-sign"},
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail root: %v", err)
	}
	if !rootDetail.IsCA || rootDetail.Type != "CA" || rootDetail.Status != "ACTIVE" {
		t.Fatalf("unexpected root detail: %+v", rootDetail)
	}
	assertNoSecretPEM(t, "CertificateDetail", rootDetail, "BEGIN CERTIFICATE", "certificate_pem")

	leafCN := "dto-leaf-" + suffix + ".example.test"
	leafDetail, err := svc.IssueCertificateDetail(testCtx, IssueRequest{
		Type:         pki.TypeLeaf,
		Subject:      pkix.Name{CommonName: leafCN, Organization: []string{"Example"}},
		SANs:         pki.SANs{DNSNames: []string{leafCN}},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(12 * time.Hour),
		KeyType:      "ed25519",
		IssuerID:     rootDetail.ID,
		KeyUsages:    []string{"digital-signature"},
		ExtKeyUsages: []string{"server-auth"},
	})
	if err != nil {
		t.Fatalf("IssueCertificateDetail leaf: %v", err)
	}
	if leafDetail.IssuerID != rootDetail.ID || leafDetail.IssuerSerialNumber != rootDetail.SerialNumber {
		t.Fatalf("leaf issuer links missing: %+v", leafDetail)
	}
	if len(leafDetail.SANs) != 1 || leafDetail.SANs[0].Kind != "DNS" || leafDetail.SANs[0].Value != leafCN {
		t.Fatalf("leaf SANs = %+v", leafDetail.SANs)
	}
	if len(leafDetail.KeyUsage) == 0 || len(leafDetail.ExtendedKeyUsage) == 0 {
		t.Fatalf("leaf usages missing: %+v", leafDetail)
	}
	assertNoSecretPEM(t, "CertificateDetail leaf", leafDetail, "BEGIN CERTIFICATE", "certificate_pem")

	csrDetail, err := svc.GenerateCSRDetail(testCtx, GenerateCSRRequest{
		Subject: pkix.Name{CommonName: "dto-csr-" + suffix},
		SANs:    pki.SANs{DNSNames: []string{"dto-csr-" + suffix + ".example.test"}},
		KeyType: "ed25519",
	})
	if err != nil {
		t.Fatalf("GenerateCSRDetail: %v", err)
	}
	if len(csrDetail.SANs) != 1 || csrDetail.Status != "PENDING" {
		t.Fatalf("unexpected CSR detail: %+v", csrDetail)
	}
	assertNoSecretPEM(t, "CSRDetail", csrDetail, "CERTIFICATE REQUEST", "csr_pem")

	signedDetail, err := svc.SignCSRDetail(testCtx, SignCSRRequest{
		ID:           csrDetail.ID,
		Type:         "LEAF",
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(12 * time.Hour),
		KeyUsages:    []string{"digital-signature"},
		ExtKeyUsages: []string{"server-auth"},
		IssuerID:     rootDetail.ID,
	})
	if err != nil {
		t.Fatalf("SignCSRDetail: %v", err)
	}
	if signedDetail.ID == "" || signedDetail.IssuerID != rootDetail.ID {
		t.Fatalf("unexpected signed cert detail: %+v", signedDetail)
	}

	crlDetail, err := svc.GenerateCRLDetail(testCtx, GenerateCRLRequest{
		IssuerID: rootDetail.ID,
		TTL:      "24h",
	})
	if err != nil {
		t.Fatalf("GenerateCRLDetail: %v", err)
	}
	if crlDetail.IssuerID != rootDetail.ID || crlDetail.EntryCount != 0 || len(crlDetail.Entries) != 0 {
		t.Fatalf("unexpected CRL detail: %+v", crlDetail)
	}
	assertNoSecretPEM(t, "CRLDetail", crlDetail, "X509 CRL", "crl_pem")
	summaries, err := svc.ListCRLSummaries(testCtx, ListCRLsRequest{IssuerID: rootDetail.ID})
	if err != nil || len(summaries) != 1 || summaries[0].ID != crlDetail.ID {
		t.Fatalf("ListCRLSummaries = %+v, err=%v", summaries, err)
	}

	updatedCSR, err := svc.GetCSRDetail(testCtx, csrDetail.ID)
	if err != nil {
		t.Fatalf("GetCSRDetail: %v", err)
	}
	if updatedCSR.Status != "SIGNED" || updatedCSR.CertificateID != signedDetail.ID || updatedCSR.ReviewedAt == nil {
		t.Fatalf("signed CSR detail missing review data: %+v", updatedCSR)
	}

	tpl, err := svc.CreateCertificateTemplateDetail(testCtx, CertificateTemplateRequest{
		Name:          "DTO Template " + suffix,
		Description:   "template",
		CertType:      "LEAF",
		KeyAlgorithm:  "ed25519",
		ValidityHours: 24,
	})
	if err != nil {
		t.Fatalf("CreateCertificateTemplateDetail: %v", err)
	}
	if tpl.ID == "" || tpl.ValidityHours != 24 {
		t.Fatalf("unexpected template detail: %+v", tpl)
	}
	if _, err := svc.GetCertificateTemplateDetail(testCtx, tpl.ID); err != nil {
		t.Fatalf("GetCertificateTemplateDetail: %v", err)
	}
	templates, err := svc.ListCertificateTemplateDetails(testCtx)
	if err != nil || len(templates) == 0 {
		t.Fatalf("ListCertificateTemplateDetails len=%d err=%v", len(templates), err)
	}

	setting, err := svc.SetSettingDetail(testCtx, SettingRenewalWindowDays, "45")
	if err != nil {
		t.Fatalf("SetSettingDetail: %v", err)
	}
	if setting.Type != SettingTypeInt || setting.IsDefault || setting.Value != "45" {
		t.Fatalf("unexpected setting detail: %+v", setting)
	}
	settingDetails, err := svc.ListSettingDetails(testCtx)
	if err != nil || len(settingDetails) == 0 {
		t.Fatalf("ListSettingDetails len=%d err=%v", len(settingDetails), err)
	}

	events, err := svc.ListAuditEventDetails(testCtx, 20, 0)
	if err != nil || len(events) == 0 {
		t.Fatalf("ListAuditEventDetails len=%d err=%v", len(events), err)
	}
}
