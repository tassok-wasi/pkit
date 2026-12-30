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
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tassok-wasi/pkit/internal/crypto"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/store"
)

// DoctorFinding describes one health/compliance issue or warning.
type DoctorFinding struct {
	Severity string `json:"severity"` // issue | warning
	Code     string `json:"code"`
	Entity   string `json:"entity"`
	EntityID string `json:"entity_id,omitempty"`
	Name     string `json:"name,omitempty"`
	Message  string `json:"message"`
}

// DoctorSummary contains counts of inspected and problematic objects.
type DoctorSummary struct {
	Certificates         int `json:"certificates"`
	Keys                 int `json:"keys"`
	CRLs                 int `json:"crls"`
	PendingCSRs          int `json:"pending_csrs"`
	ExpiredCertificates  int `json:"expired_certificates"`
	ExpiringCertificates int `json:"expiring_certificates"`
	ExpiredCRLs          int `json:"expired_crls"`
	AuditEvents          int `json:"audit_events"`
}

// DoctorReport is the result of a pkit health/compliance check.
type DoctorReport struct {
	OK       bool            `json:"ok"`
	Summary  DoctorSummary   `json:"summary"`
	Issues   []DoctorFinding `json:"issues"`
	Warnings []DoctorFinding `json:"warnings"`
}

// Doctor inspects the keystore, audit chain, certificates, keys, and CRLs for
// integrity and policy problems. It is read-only.
func (s *Service) Doctor(ctx context.Context) (DoctorReport, error) {
	report := DoctorReport{OK: true, Issues: []DoctorFinding{}, Warnings: []DoctorFinding{}}
	addIssue := func(code, entity, id, name, format string, args ...any) {
		report.OK = false
		report.Issues = append(report.Issues, DoctorFinding{
			Severity: "issue", Code: code, Entity: entity, EntityID: id, Name: name,
			Message: fmt.Sprintf(format, args...),
		})
	}
	addWarning := func(code, entity, id, name, format string, args ...any) {
		report.Warnings = append(report.Warnings, DoctorFinding{
			Severity: "warning", Code: code, Entity: entity, EntityID: id, Name: name,
			Message: fmt.Sprintf(format, args...),
		})
	}

	if err := store.CheckIntegrity(s.db); err != nil {
		addIssue("keystore_integrity", "keystore", "", "", "database integrity check failed: %v", err)
	}
	initialized, err := s.IsKeystoreInitialized(ctx)
	if err != nil {
		addIssue("keystore_init", "keystore", "", "", "failed to inspect keystore initialization: %v", err)
	} else if !initialized {
		if _, dekErr := crypto.GetActiveDEK(); dekErr != nil {
			addIssue("keystore_uninitialized", "keystore", "", "", "keystore encryption is not initialized")
		}
	}

	auditResult, err := s.VerifyAuditChain(ctx)
	if err != nil {
		addIssue("audit_verify", "audit", "", "", "failed to verify audit chain: %v", err)
	} else {
		report.Summary.AuditEvents = auditResult.Total
		if !auditResult.Valid {
			addIssue("audit_chain", "audit", auditResult.BrokenAtID, "", "audit chain invalid: %s", auditResult.Message)
		}
	}

	if err := s.doctorCertificates(ctx, &report, addIssue, addWarning); err != nil {
		return DoctorReport{}, err
	}
	if err := s.doctorKeys(ctx, &report, addIssue, addWarning); err != nil {
		return DoctorReport{}, err
	}
	if err := s.doctorCRLs(ctx, &report, addIssue, addWarning); err != nil {
		return DoctorReport{}, err
	}
	if page, err := s.QueryCSRs(ctx, ListCSRsRequest{Status: "PENDING", Limit: 1}); err == nil {
		report.Summary.PendingCSRs = int(page.Total)
	}
	return report, nil
}

func (s *Service) doctorCertificates(ctx context.Context, report *DoctorReport, addIssue, addWarning func(string, string, string, string, string, ...any)) error {
	records, err := s.q.ListCertificateRecords(ctx)
	if err != nil {
		return dbError("certificates", err)
	}
	report.Summary.Certificates = len(records)
	now := time.Now()
	expiryWarningDays := 0
	if raw, err := s.GetSetting(ctx, SettingExpiryWarningDays); err == nil {
		if parsed, convErr := strconv.Atoi(strings.TrimSpace(raw)); convErr == nil && parsed > 0 {
			expiryWarningDays = parsed
		}
	}
	parsedCerts := make(map[string]*x509.Certificate, len(records))
	for _, rec := range records {
		cert, parseErr := crypto.ParseCertificate([]byte(rec.CertificatePem))
		if parseErr != nil {
			addIssue("certificate_parse", "certificate", rec.ID, rec.CommonName, "certificate PEM cannot be parsed: %v", parseErr)
			continue
		}
		parsedCerts[rec.ID] = cert

		validation := pki.ValidateCertificate(cert)
		for _, issue := range validation.Issues {
			code := "certificate_validation"
			if strings.Contains(strings.ToLower(issue), "expired") {
				code = "certificate_expired"
				if rec.Status != "REVOKED" {
					report.Summary.ExpiredCertificates++
				}
			}
			addIssue(code, "certificate", rec.ID, rec.CommonName, "%s", issue)
		}
		for _, warning := range validation.Warnings {
			addWarning("certificate_validation", "certificate", rec.ID, rec.CommonName, "%s", warning)
		}
		if expiryWarningDays > 0 && (!rec.IsRevoked.Valid || rec.IsRevoked.Int64 == 0) {
			remaining := cert.NotAfter.Sub(now)
			if remaining > 0 && remaining <= time.Duration(expiryWarningDays)*24*time.Hour {
				report.Summary.ExpiringCertificates++
				if remaining > 30*24*time.Hour || expiryWarningDays < 30 {
					addWarning("certificate_expiring", "certificate", rec.ID, rec.CommonName, "certificate expires in %.1f days (warning window: %d days)", remaining.Hours()/24, expiryWarningDays)
				}
			}
		}

		// CA / leaf structural invariants.
		if cert.IsCA {
			if !cert.BasicConstraintsValid {
				addIssue("ca_basic_constraints", "certificate", rec.ID, rec.CommonName, "CA certificate lacks valid basic constraints")
			}
			if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0 {
				addIssue("ca_cert_sign", "certificate", rec.ID, rec.CommonName, "CA certificate does not have the certSign key usage")
			}
		} else {
			if cert.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
				addIssue("leaf_ca_usage", "certificate", rec.ID, rec.CommonName, "leaf certificate has CA-only key usage (certSign/crlSign)")
			}
		}

		// Issuer link/signature/validity checks.
		selfSigned := cert.Issuer.String() == cert.Subject.String()
		if !selfSigned {
			issuerID := rec.IssuerID.String
			if issuerID == "" {
				addIssue("certificate_missing_issuer", "certificate", rec.ID, rec.CommonName, "non-root certificate has no linked issuer certificate")
			} else if issuerRec, err := s.q.GetCertificateByID(ctx, issuerID); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					addIssue("certificate_missing_issuer", "certificate", rec.ID, rec.CommonName, "linked issuer %s does not exist", issuerID)
				} else {
					return dbError("issuer certificate", err)
				}
			} else if issuerCert, ok := parsedCerts[issuerRec.ID]; ok {
				if err := cert.CheckSignatureFrom(issuerCert); err != nil {
					addIssue("certificate_signature", "certificate", rec.ID, rec.CommonName, "signature does not verify against linked issuer %s: %v", issuerRec.CommonName, err)
				}
				if cert.NotAfter.After(issuerCert.NotAfter.Add(time.Second)) {
					addIssue("certificate_validity", "certificate", rec.ID, rec.CommonName, "certificate expiry exceeds issuer expiry")
				}
				if cert.NotBefore.Before(issuerCert.NotBefore.Add(-time.Second)) {
					addWarning("certificate_not_before", "certificate", rec.ID, rec.CommonName, "certificate is valid before its issuer's validity start")
				}
			}
		}
	}
	// Report CAs without a CRL as a warning only if they have a stored key
	// (air-gapped CAs may intentionally not publish CRLs from this keystore).
	for _, rec := range records {
		if !strings.EqualFold(rec.Type, string(pki.TypeRootCA)) && !strings.EqualFold(rec.Type, string(pki.TypeIntermediate)) {
			continue
		}
		if rec.IsRevoked.Valid && rec.IsRevoked.Int64 == 1 {
			continue
		}
		if _, err := s.q.GetLatestCRL(ctx, rec.ID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				addWarning("ca_missing_crl", "certificate", rec.ID, rec.CommonName, "CA has no generated CRL")
			}
		}
	}
	return nil
}

func (s *Service) doctorKeys(ctx context.Context, report *DoctorReport, addIssue, addWarning func(string, string, string, string, string, ...any)) error {
	keys, err := s.q.ListAllKeys(ctx)
	if err != nil {
		return dbError("keys", err)
	}
	report.Summary.Keys = len(keys)
	for _, key := range keys {
		if strings.EqualFold(key.Status, "COMPROMISED") {
			addWarning("key_compromised", "key", key.ID, key.Name, "key pair is marked COMPROMISED")
		}
		if key.KeyType.Valid && strings.HasPrefix(strings.ToLower(key.KeyType.String), "rsa-") && key.KeySize.Valid && key.KeySize.Int64 < 2048 {
			addIssue("key_weak", "key", key.ID, key.Name, "RSA key length %d bits is below the 2048-bit minimum", key.KeySize.Int64)
		}
	}
	return nil
}

func (s *Service) doctorCRLs(ctx context.Context, report *DoctorReport, addIssue, addWarning func(string, string, string, string, string, ...any)) error {
	crls, err := s.q.ListEveryCRL(ctx)
	if err != nil {
		return dbError("CRLs", err)
	}
	report.Summary.CRLs = len(crls)
	now := time.Now()
	for _, rec := range crls {
		crl, parseErr := crypto.ParseCRL([]byte(rec.CrlPem))
		if parseErr != nil {
			addIssue("crl_parse", "crl", rec.ID, rec.Name, "CRL PEM cannot be parsed: %v", parseErr)
			continue
		}
		validation := pki.ValidateCRL(crl)
		for _, issue := range validation.Issues {
			code := "crl_validation"
			if strings.Contains(strings.ToLower(issue), "expired") {
				code = "crl_expired"
				report.Summary.ExpiredCRLs++
			}
			addIssue(code, "crl", rec.ID, rec.Name, "%s", issue)
		}
		for _, warning := range validation.Warnings {
			addWarning("crl_validation", "crl", rec.ID, rec.Name, "%s", warning)
		}
		if rec.NextUpdate.Before(now) && !hasIssue(report.Issues, "crl_expired", rec.ID) {
			report.Summary.ExpiredCRLs++
			addIssue("crl_expired", "crl", rec.ID, rec.Name, "CRL expired on %s", rec.NextUpdate.Format(time.RFC3339))
		}
		issuerRec, err := s.q.GetCertificateByID(ctx, rec.IssuerID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				addIssue("crl_missing_issuer", "crl", rec.ID, rec.Name, "CRL issuer %s does not exist", rec.IssuerID)
				continue
			}
			return dbError("CRL issuer", err)
		}
		issuerCert, parseErr := crypto.ParseCertificate([]byte(issuerRec.CertificatePem))
		if parseErr != nil {
			continue
		}
		if err := crl.CheckSignatureFrom(issuerCert); err != nil {
			addIssue("crl_signature", "crl", rec.ID, rec.Name, "CRL signature does not verify against issuer %s: %v", issuerRec.CommonName, err)
		}
	}
	return nil
}

func hasIssue(issues []DoctorFinding, code, id string) bool {
	for _, item := range issues {
		if item.Code == code && item.EntityID == id {
			return true
		}
	}
	return false
}
