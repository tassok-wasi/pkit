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
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tassok-wasi/pkit/internal/crypto"
	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/export"
	"github.com/tassok-wasi/pkit/internal/logger"
	"github.com/tassok-wasi/pkit/internal/pki"
	store "github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/internal/util"
)

// GenerateCSRRequest describes a certificate signing request to generate.
type GenerateCSRRequest struct {
	Subject pkix.Name `json:"subject"`
	SANs    pki.SANs  `json:"sans"`
	KeyType string    `json:"key_type"`
	KeyID   string    `json:"key_id"`
}

// ListCSRsRequest filters, sorts, and paginates a CSR listing.
type ListCSRsRequest struct {
	Limit   int    `json:"limit"`
	Offset  int    `json:"offset"`
	Status  string `json:"status"`
	Search  string `json:"search"`
	SortBy  string `json:"sort_by"`
	SortDir string `json:"sort_dir"`
}

// CSRSummary is a normalized row for listing CSRs.
type CSRSummary struct {
	ID            string         `json:"id"`
	CommonName    string         `json:"common_name"`
	KeyID         string         `json:"key_id"`
	KeyAlgorithm  string         `json:"key_algorithm"`
	Status        string         `json:"status"`
	IsExternal    bool           `json:"is_external"`
	CertificateID sql.NullString `json:"certificate_id"`
	ReviewedAt    sql.NullTime   `json:"reviewed_at"`
	CreatedAt     time.Time      `json:"created_at"`
}

// SignCSRRequest describes signing a pending CSR into a certificate.
type SignCSRRequest struct {
	ID                    string    `json:"id"`
	Type                  string    `json:"type"`
	NotBefore             time.Time `json:"not_before,omitempty"`
	NotAfter              time.Time `json:"not_after,omitempty"`
	KeyUsages             []string  `json:"key_usages"`
	ExtKeyUsages          []string  `json:"ext_key_usages"`
	PathLen               *int      `json:"path_len"`
	IssuerID              string    `json:"issuer_id"`
	TemplateID            string    `json:"template_id"`
	CRLDistributionPoints []string  `json:"crl_distribution_points"`
	OCSPURLs              []string  `json:"ocsp_urls"`
	CAIssuerURLs          []string  `json:"ca_issuer_urls"`

	PermittedDNSDomains     []string `json:"permitted_dns_domains"`
	ExcludedDNSDomains      []string `json:"excluded_dns_domains"`
	PermittedIPRanges       []string `json:"permitted_ip_ranges"`
	ExcludedIPRanges        []string `json:"excluded_ip_ranges"`
	PermittedEmailAddresses []string `json:"permitted_email_addresses"`
	ExcludedEmailAddresses  []string `json:"excluded_email_addresses"`
	PermittedURIDomains     []string `json:"permitted_uri_domains"`
	ExcludedURIDomains      []string `json:"excluded_uri_domains"`
	PolicyOIDs              []string `json:"policy_oids"`
	InhibitAnyPolicy        *int     `json:"inhibit_any_policy,omitempty"`
}

// CSRVerifyResult carries the outcome of a CSR integrity check.
type CSRVerifyResult struct {
	CSR       *x509.CertificateRequest `json:"csr"`
	KeyDetail string                   `json:"key_detail"`
	Issues    []string                 `json:"issues"`
}

// GenerateCSR builds a certificate signing request and persists it.
func (s *Service) GenerateCSR(ctx context.Context, req GenerateCSRRequest) (created sqlc.Csr, retErr error) {
	dbKey, autoKey, err := s.resolveKey(ctx, req.KeyID, req.Subject.CommonName, pki.TypeLeaf, req.KeyType)
	if err != nil {
		return sqlc.Csr{}, pkgerr.Wrap(pkgerr.KindValidation, err, "failed to resolve key for CSR")
	}
	if autoKey {
		defer func() {
			if retErr != nil {
				_ = s.q.DeleteKeyByID(ctx, dbKey.ID)
			}
		}()
	}

	privateKey, publicKey, err := parseKeyRecord(dbKey)
	if err != nil {
		return sqlc.Csr{}, wrapError(err, "failed to decrypt or parse key")
	}

	keyType := strings.ToLower(strings.TrimSpace(dbKey.Algorithm))
	if keyType == "" {
		keyType = strings.ToLower(strings.TrimSpace(req.KeyType))
		if keyType == "" {
			keyType = "ecdsa-256"
		}
	}
	signatureAlgo, err := crypto.GetSignatureAlgorithm(keyType)
	if err != nil {
		return sqlc.Csr{}, pkgerr.Validation("invalid key type for CSR signing: %v", err)
	}

	csrTemplate := x509.CertificateRequest{
		Subject:            req.Subject,
		DNSNames:           req.SANs.DNSNames,
		EmailAddresses:     req.SANs.EmailAddresses,
		IPAddresses:        req.SANs.IPAddresses,
		URIs:               req.SANs.URIs,
		SignatureAlgorithm: signatureAlgo,
	}

	csr, err := x509.CreateCertificateRequest(rand.Reader, &csrTemplate, privateKey)
	if err != nil {
		return sqlc.Csr{}, pkgerr.Internal(err, "failed to create CSR")
	}

	csrPem, err := crypto.EncodeToPem(csr, "CERTIFICATE REQUEST")
	if err != nil {
		return sqlc.Csr{}, pkgerr.Internal(err, "failed to encode CSR")
	}

	org, orgUnit, locality, province, country := subjectColumns(csrTemplate.Subject)
	keyAlg, _, _ := publicKeyMetadata(publicKey)

	csrSANs := csrSANRows(&csrTemplate)

	err = store.RunInTx(ctx, s.db, func(txQuerier sqlc.Querier) error {
		var txErr error
		created, txErr = createWithIDRetry("csrs", func() (sqlc.Csr, error) {
			return txQuerier.CreateCSR(ctx, sqlc.CreateCSRParams{
				CommonName:           csrTemplate.Subject.CommonName,
				KeyID:                sql.NullString{String: dbKey.ID, Valid: true},
				Organization:         org,
				OrganizationalUnit:   orgUnit,
				Locality:             locality,
				Province:             province,
				Country:              country,
				KeyAlgorithm:         nullString(keyAlg),
				PublicKeyFingerprint: nullString(publicKeyFingerprint(publicKey)),
				Status:               "PENDING",
				CsrPem:               string(csrPem),
				CertificateID:        sql.NullString{},
			})
		})
		if txErr != nil {
			return dbError("CSR", txErr)
		}
		for _, san := range csrSANs {
			if txErr := txQuerier.CreateCSRSAN(ctx, sqlc.CreateCSRSANParams{
				CsrID: created.ID,
				Kind:  san.kind,
				Value: san.value,
			}); txErr != nil {
				return pkgerr.Wrap(pkgerr.KindInternal, txErr, "failed to store CSR SAN")
			}
		}
		return nil
	})
	if err != nil {
		retErr = wrapError(err, "transaction failed, data rolled back")
		return sqlc.Csr{}, retErr
	}
	s.audit(ctx, AuditEventCSRCreated, AuditEntityCSR, created.ID, map[string]any{"common_name": created.CommonName})
	logger.Debug("CSR generated", "id", created.ID, "common_name", created.CommonName)
	return created, nil
}

// ImportCSR validates and stores an externally generated CSR. The CSR has no
// local key_id; it can still be signed using its embedded public key.
func (s *Service) ImportCSR(ctx context.Context, csrPEM string) (sqlc.Csr, error) {
	parsed, err := crypto.ParseCSR(strings.TrimSpace(csrPEM))
	if err != nil {
		return sqlc.Csr{}, pkgerr.Validation("invalid CSR PEM: %v", err)
	}
	if err := parsed.CheckSignature(); err != nil {
		return sqlc.Csr{}, pkgerr.Validation("CSR signature verification failed: %v", err)
	}

	canonicalPEM, err := crypto.EncodeToPem(parsed.Raw, "CERTIFICATE REQUEST")
	if err != nil {
		return sqlc.Csr{}, pkgerr.Internal(err, "failed to encode imported CSR")
	}
	org, orgUnit, locality, province, country := subjectColumns(parsed.Subject)
	keyAlg, _, _ := publicKeyMetadata(parsed.PublicKey)
	sans := csrSANRows(parsed)

	var created sqlc.Csr
	err = store.RunInTx(ctx, s.db, func(txQuerier sqlc.Querier) error {
		var txErr error
		created, txErr = createWithIDRetry("csrs", func() (sqlc.Csr, error) {
			return txQuerier.CreateCSR(ctx, sqlc.CreateCSRParams{
				CommonName:           parsed.Subject.CommonName,
				KeyID:                sql.NullString{},
				Organization:         org,
				OrganizationalUnit:   orgUnit,
				Locality:             locality,
				Province:             province,
				Country:              country,
				KeyAlgorithm:         nullString(keyAlg),
				PublicKeyFingerprint: nullString(publicKeyFingerprint(parsed.PublicKey)),
				Status:               "PENDING",
				CsrPem:               string(canonicalPEM),
				CertificateID:        sql.NullString{},
			})
		})
		if txErr != nil {
			return dbError("CSR", txErr)
		}
		for _, san := range sans {
			if txErr := txQuerier.CreateCSRSAN(ctx, sqlc.CreateCSRSANParams{
				CsrID: created.ID,
				Kind:  san.kind,
				Value: san.value,
			}); txErr != nil {
				return pkgerr.Wrap(pkgerr.KindInternal, txErr, "failed to store CSR SAN")
			}
		}
		return nil
	})
	if err != nil {
		return sqlc.Csr{}, wrapError(err, "transaction failed, data rolled back")
	}
	s.audit(ctx, AuditEventCSRImported, AuditEntityCSR, created.ID, map[string]any{"common_name": created.CommonName})
	logger.Debug("CSR imported", "id", created.ID, "common_name", created.CommonName)
	return created, nil
}

// csrSANRows extracts SAN rows from a certificate request.
func csrSANRows(csr *x509.CertificateRequest) []certificateSANRow {
	rows := make([]certificateSANRow, 0)
	for _, name := range csr.DNSNames {
		rows = append(rows, certificateSANRow{kind: "DNS", value: name})
	}
	for _, ip := range csr.IPAddresses {
		rows = append(rows, certificateSANRow{kind: "IP", value: ip.String()})
	}
	for _, email := range csr.EmailAddresses {
		rows = append(rows, certificateSANRow{kind: "EMAIL", value: email})
	}
	for _, uri := range csr.URIs {
		rows = append(rows, certificateSANRow{kind: "URI", value: uri.String()})
	}
	return rows
}

// ListCSRs returns CSRs matching the given filters.
func (s *Service) ListCSRs(ctx context.Context, req ListCSRsRequest) ([]CSRSummary, error) {
	statusFilter := sql.NullString{String: req.Status, Valid: req.Status != ""}
	search := strings.TrimSpace(req.Search)
	searchFilter := sql.NullString{String: search, Valid: search != ""}

	var summaries []CSRSummary

	if req.Limit == 0 && req.Offset == 0 {
		csrs, err := s.q.ListAllCSRs(ctx, sqlc.ListAllCSRsParams{
			Status: statusFilter,
			Search: searchFilter,
		})
		if err != nil {
			return nil, dbError("CSRs", err)
		}
		for _, c := range csrs {
			summaries = append(summaries, CSRSummary{
				ID:            c.ID,
				CommonName:    c.CommonName,
				KeyID:         c.KeyID.String,
				KeyAlgorithm:  c.KeyAlgorithm.String,
				Status:        c.Status,
				IsExternal:    !c.KeyID.Valid || c.KeyID.String == "",
				CertificateID: c.CertificateID,
				ReviewedAt:    c.ReviewedAt,
				CreatedAt:     c.CreatedAt,
			})
		}
		return summaries, nil
	}

	csrs, err := s.q.ListCSRs(ctx, sqlc.ListCSRsParams{
		Status: statusFilter,
		Search: searchFilter,
		Limit:  int64(req.Limit),
		Offset: int64(req.Offset),
	})
	if err != nil {
		return nil, dbError("CSRs", err)
	}
	for _, c := range csrs {
		summaries = append(summaries, CSRSummary{
			ID:            c.ID,
			CommonName:    c.CommonName,
			KeyID:         c.KeyID.String,
			KeyAlgorithm:  c.KeyAlgorithm.String,
			Status:        c.Status,
			IsExternal:    !c.KeyID.Valid || c.KeyID.String == "",
			CertificateID: c.CertificateID,
			ReviewedAt:    c.ReviewedAt,
			CreatedAt:     c.CreatedAt,
		})
	}
	return summaries, nil
}

// GetCSR returns the raw stored record for a CSR.
func (s *Service) GetCSR(ctx context.Context, id string) (sqlc.Csr, error) {
	rec, err := s.q.GetCSRByID(ctx, id)
	if err != nil {
		return sqlc.Csr{}, dbError("CSR", err)
	}
	return rec, nil
}

// GetParsedCSR returns the parsed X.509 certificate request for a stored record.
func (s *Service) GetParsedCSR(ctx context.Context, id string) (*x509.CertificateRequest, error) {
	rec, err := s.q.GetCSRByID(ctx, id)
	if err != nil {
		return nil, dbError("CSR", err)
	}
	csr, err := crypto.ParseCSR(rec.CsrPem)
	if err != nil {
		return nil, pkgerr.Internal(err, "failed to parse CSR")
	}
	return csr, nil
}

// VerifyCSR checks the self-signature, key strength, and stored-key match of a CSR.
func (s *Service) VerifyCSR(ctx context.Context, id string) (CSRVerifyResult, error) {
	csrRecord, err := s.q.GetCSRByID(ctx, id)
	if err != nil {
		return CSRVerifyResult{}, dbError("CSR", err)
	}

	parsedCSR, err := crypto.ParseCSR(csrRecord.CsrPem)
	if err != nil {
		return CSRVerifyResult{}, pkgerr.Internal(err, "failed to parse CSR")
	}

	var issues []string

	if err := parsedCSR.CheckSignature(); err != nil {
		issues = append(issues, fmt.Sprintf("Signature: INVALID (%v)", err))
	}

	keyDetail := "Unknown"
	switch pub := parsedCSR.PublicKey.(type) {
	case *rsa.PublicKey:
		bitLen := pub.N.BitLen()
		keyDetail = fmt.Sprintf("RSA %d-bit", bitLen)
		if bitLen < 2048 {
			issues = append(issues, fmt.Sprintf("Key Strength: WEAK (%d bits < 2048 required)", bitLen))
		}
	default:
		keyDetail = fmt.Sprintf("%T", pub)
	}

	if csrRecord.KeyID.Valid && csrRecord.KeyID.String != "" {
		keyRecord, err := s.q.GetKeyByID(ctx, csrRecord.KeyID.String)
		if err == nil {
			keyBlock, _ := pem.Decode([]byte(keyRecord.PublicKeyPem))
			if keyBlock != nil {
				storedPubKey, err := x509.ParsePKIXPublicKey(keyBlock.Bytes)
				if err == nil {
					if !crypto.PublicKeysEqual(parsedCSR.PublicKey, storedPubKey) {
						issues = append(issues, "Key Match: Public key does NOT match stored key pair")
					}
				}
			}
		}
	}

	if parsedCSR.Subject.CommonName == "" {
		issues = append(issues, "Subject: Missing Common Name (CN)")
	}

	return CSRVerifyResult{
		CSR:       parsedCSR,
		KeyDetail: keyDetail,
		Issues:    issues,
	}, nil
}

// ValidateCSR runs sanity and policy checks on a stored CSR.
func (s *Service) ValidateCSR(ctx context.Context, id string) (pki.ValidationResult, error) {
	csr, err := s.GetParsedCSR(ctx, id)
	if err != nil {
		return pki.ValidationResult{}, err
	}
	return pki.ValidateCSR(csr), nil
}

// DiffCSRs compares two stored CSRs.
func (s *Service) DiffCSRs(ctx context.Context, id1, id2 string) (DiffResult, error) {
	rec1, err := s.q.GetCSRByID(ctx, id1)
	if err != nil {
		return DiffResult{}, dbError("CSR "+id1, err)
	}
	rec2, err := s.q.GetCSRByID(ctx, id2)
	if err != nil {
		return DiffResult{}, dbError("CSR "+id2, err)
	}

	csr1, err := crypto.ParseCSR(rec1.CsrPem)
	if err != nil {
		return DiffResult{}, pkgerr.Internal(err, "failed to parse CSR %s", id1)
	}
	csr2, err := crypto.ParseCSR(rec2.CsrPem)
	if err != nil {
		return DiffResult{}, pkgerr.Internal(err, "failed to parse CSR %s", id2)
	}

	return DiffResult{
		Name1: csr1.Subject.CommonName,
		Name2: csr2.Subject.CommonName,
		Diffs: pki.CompareCSRs(csr1, csr2),
	}, nil
}

// SignCSR issues a certificate from a pending CSR and marks the CSR as signed.
func (s *Service) SignCSR(ctx context.Context, req SignCSRRequest) (sqlc.Certificate, error) {
	tpl, tplSANs, err := s.loadTemplate(ctx, req.TemplateID)
	if err != nil {
		return sqlc.Certificate{}, err
	}
	applySignCSRTemplate(&req, tpl)
	templateID := ""
	if tpl != nil {
		templateID = tpl.ID
	}

	hours, notBefore, notAfter, err := resolveValidity(req.NotBefore, req.NotAfter)
	if err != nil {
		return sqlc.Certificate{}, err
	}

	dbCsr, err := s.q.GetCSRByID(ctx, req.ID)
	if err != nil {
		return sqlc.Certificate{}, dbError("CSR", err)
	}
	if dbCsr.Status != "PENDING" {
		return sqlc.Certificate{}, pkgerr.Conflict("CSR %s is not pending (status: %s)", dbCsr.ID, dbCsr.Status)
	}

	csr, err := crypto.ParseCSR(dbCsr.CsrPem)
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Internal(err, "failed to parse CSR")
	}
	if err := csr.CheckSignature(); err != nil {
		return sqlc.Certificate{}, pkgerr.Validation("CSR signature verification failed: %v", err)
	}
	if err := validateCSRTemplatePolicy(&req, tpl, tplSANs, csr, hours); err != nil {
		return sqlc.Certificate{}, err
	}

	if dbCsr.KeyID.Valid && dbCsr.KeyID.String != "" {
		keyRecord, err := s.q.GetKeyByID(ctx, dbCsr.KeyID.String)
		if err != nil {
			return sqlc.Certificate{}, dbError("CSR key", err)
		}
		_, storedPublicKey, err := parseKeyRecord(keyRecord)
		if err != nil {
			return sqlc.Certificate{}, wrapError(err, "failed to decrypt or parse key")
		}
		if !crypto.PublicKeysEqual(csr.PublicKey, storedPublicKey) {
			return sqlc.Certificate{}, pkgerr.Validation("CSR public key does not match the associated stored key pair")
		}
	}

	certType := pki.CertType(req.Type)
	if certType != pki.TypeLeaf && certType != pki.TypeIntermediate {
		return sqlc.Certificate{}, pkgerr.Validation("unsupported certificate type for CSR signing: %s", req.Type)
	}

	issuerCert, issuerPrivateKey, issuerSerial, issuerID, err := s.resolveIssuer(ctx, req.IssuerID)
	if err != nil {
		return sqlc.Certificate{}, err
	}
	issuerAncestors, err := s.issuerAncestors(ctx, issuerCert)
	if err != nil {
		return sqlc.Certificate{}, err
	}

	keyUsages, err := crypto.ParseKeyUsages(req.KeyUsages)
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Validation("invalid key usage: %v", err)
	}
	extKeyUsages, err := crypto.ParseExtKeyUsages(req.ExtKeyUsages)
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Validation("invalid extended key usage: %v", err)
	}

	signSANs := pki.SANs{
		DNSNames:       csr.DNSNames,
		IPAddresses:    csr.IPAddresses,
		EmailAddresses: csr.EmailAddresses,
		URIs:           csr.URIs,
	}
	if len(signSANs.DNSNames) == 0 && len(signSANs.IPAddresses) == 0 && len(signSANs.EmailAddresses) == 0 && len(signSANs.URIs) == 0 && len(tplSANs) > 0 {
		if err := applyTemplateSANs(&signSANs, tplSANs); err != nil {
			return sqlc.Certificate{}, err
		}
	}
	cert, err := pki.IssueCertificate(pki.CertOptions{
		Type:       certType,
		Subject:    csr.Subject,
		SANs:       signSANs,
		TTLInHours: hours,
		NotBefore:  notBefore,
		NotAfter:   notAfter,
		KeyPair: &pki.KeyPair{
			PublicKey: csr.PublicKey,
		},
		ParentCert:      issuerCert,
		ParentKey:       issuerPrivateKey,
		IssuerAncestors: issuerAncestors,
		Usages: &pki.KeyUsageConfig{
			KeyUsages:    keyUsages,
			ExtKeyUsages: extKeyUsages,
		},
		PathLen:               req.PathLen,
		CRLDistributionPoints: req.CRLDistributionPoints,
		OCSPURLs:              req.OCSPURLs,
		CAIssuerURLs:          req.CAIssuerURLs,
		NameConstraints: &pki.NameConstraints{
			PermittedDNSDomains:     req.PermittedDNSDomains,
			ExcludedDNSDomains:      req.ExcludedDNSDomains,
			PermittedIPRanges:       req.PermittedIPRanges,
			ExcludedIPRanges:        req.ExcludedIPRanges,
			PermittedEmailAddresses: req.PermittedEmailAddresses,
			ExcludedEmailAddresses:  req.ExcludedEmailAddresses,
			PermittedURIDomains:     req.PermittedURIDomains,
			ExcludedURIDomains:      req.ExcludedURIDomains,
		},
		PolicyOIDs:       req.PolicyOIDs,
		InhibitAnyPolicy: req.InhibitAnyPolicy,
	})
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Validation("failed to issue certificate: %v", err)
	}

	var created sqlc.Certificate
	err = store.RunInTx(ctx, s.db, func(txQuerier sqlc.Querier) error {
		var txErr error
		created, txErr = s.storeCertificate(ctx, txQuerier, cert, certType, dbCsr.KeyID.String, templateID, issuerSerial, issuerID)
		if txErr != nil {
			return wrapError(txErr, "failed to create certificate")
		}

		updated, txErr := txQuerier.UpdateCSRStatus(ctx, sqlc.UpdateCSRStatusParams{
			Status:        "SIGNED",
			CertificateID: sql.NullString{String: created.ID, Valid: true},
			ReviewedAt:    sql.NullTime{Time: time.Now().UTC(), Valid: true},
			ID:            dbCsr.ID,
		})
		if txErr != nil {
			return dbError("CSR", txErr)
		}
		if updated != 1 {
			return pkgerr.Conflict("CSR %s is no longer pending", dbCsr.ID)
		}

		return nil
	})
	if err != nil {
		return sqlc.Certificate{}, wrapError(err, "transaction failed, data rolled back")
	}
	signDetails := map[string]any{"certificate_id": created.ID}
	if templateID != "" {
		signDetails["template_id"] = templateID
	}
	s.audit(ctx, AuditEventCSRSigned, AuditEntityCSR, dbCsr.ID, signDetails)
	logger.Debug("CSR signed", "csr_id", dbCsr.ID, "certificate_id", created.ID)
	return created, nil
}

// RejectCSR marks a pending CSR as rejected with a review reason.
func (s *Service) RejectCSR(ctx context.Context, id string, reason string) error {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return pkgerr.Validation("rejection reason cannot be empty")
	}
	dbCsr, err := s.q.GetCSRByID(ctx, id)
	if err != nil {
		return dbError("CSR", err)
	}
	if dbCsr.Status != "PENDING" {
		return pkgerr.Conflict("CSR %s is not pending (status: %s)", dbCsr.ID, dbCsr.Status)
	}
	updated, err := s.q.RejectCSR(ctx, sqlc.RejectCSRParams{
		ReviewReason: sql.NullString{String: reason, Valid: true},
		ReviewedAt:   sql.NullTime{Time: time.Now().UTC(), Valid: true},
		ID:           id,
	})
	if err != nil {
		return dbError("CSR", err)
	}
	if updated != 1 {
		return pkgerr.Conflict("CSR %s is no longer pending", id)
	}
	s.audit(ctx, AuditEventCSRRejected, AuditEntityCSR, id, map[string]any{"reason": reason})
	logger.Debug("CSR rejected", "id", id, "reason", reason)
	return nil
}

// RenderCSR builds a CSR export artifact in PEM or DER format.
func (s *Service) RenderCSR(ctx context.Context, req ExportRequest) (export.Artifact, error) {
	dbCsr, err := s.q.GetCSRByID(ctx, req.ID)
	if err != nil {
		return export.Artifact{}, dbError("CSR", err)
	}

	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = "pem"
	}

	var data []byte
	var ext string
	switch format {
	case "pem":
		ext = ".pem"
		data = []byte(dbCsr.CsrPem)
	case "der":
		ext = ".der"
		block, _ := pem.Decode([]byte(dbCsr.CsrPem))
		if block == nil {
			return export.Artifact{}, pkgerr.Internal(errors.New("decode failed"), "failed to decode PEM block into DER")
		}
		data = block.Bytes
	default:
		return export.Artifact{}, pkgerr.Unsupported("unsupported format %q: expected 'pem' or 'der'", req.Format)
	}

	defaultFilename := fmt.Sprintf("%s_csr", util.ToSnakeCase(dbCsr.CommonName))
	filename := export.DefaultFilename(defaultFilename, ext)
	mime := "application/x-pem-file"
	if format == "der" {
		mime = "application/pkcs10"
	}
	logger.Debug("CSR rendered for export", "id", dbCsr.ID, "format", format)
	return export.Artifact{Filename: filename, Content: data, Mode: 0o644, Format: format, MimeType: mime}, nil
}
