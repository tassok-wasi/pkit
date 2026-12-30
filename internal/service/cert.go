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
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"math/big"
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

	"software.sslmate.com/src/go-pkcs12"
)

// IssueRequest describes a certificate to issue at any tier of the hierarchy.
type IssueRequest struct {
	Type                  pki.CertType `json:"type"`
	Subject               pkix.Name    `json:"subject"`
	SANs                  pki.SANs     `json:"sans"`
	NotBefore             time.Time    `json:"not_before,omitempty"`
	NotAfter              time.Time    `json:"not_after,omitempty"`
	KeyID                 string       `json:"key_id"`
	KeyType               string       `json:"key_type"`
	IssuerID              string       `json:"issuer_id"`
	KeyUsages             []string     `json:"key_usages"`
	ExtKeyUsages          []string     `json:"ext_key_usages"`
	PathLen               *int         `json:"path_len"`
	TemplateID            string       `json:"template_id"`
	CRLDistributionPoints []string     `json:"crl_distribution_points"`
	OCSPURLs              []string     `json:"ocsp_urls"`
	CAIssuerURLs          []string     `json:"ca_issuer_urls"`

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

// RotateRequest describes a certificate rotation.
type RotateRequest struct {
	ID         string `json:"id"`
	IssuerID   string `json:"issuer_id"`
	KeyID      string `json:"key_id"`
	KeyType    string `json:"key_type"`
	TTL        string `json:"ttl,omitempty"`
	TemplateID string `json:"template_id,omitempty"`
}

// ListCertificatesRequest filters, sorts, and paginates a certificate listing.
type ListCertificatesRequest struct {
	Limit         int       `json:"limit"`
	Offset        int       `json:"offset"`
	Status        string    `json:"status"`
	Type          string    `json:"type"`
	Search        string    `json:"search"`
	IssuerID      string    `json:"issuer_id"`
	Algorithm     string    `json:"algorithm"`
	ExpiresBefore time.Time `json:"expires_before"`
	ExpiresAfter  time.Time `json:"expires_after"`
	SortBy        string    `json:"sort_by"`
	SortDir       string    `json:"sort_dir"`
}

// CertificateSummary is a normalized row for listing certificates.
type CertificateSummary struct {
	ID           string    `json:"id"`
	SerialNumber string    `json:"serial_number"`
	CommonName   string    `json:"common_name"`
	Type         string    `json:"type"`
	Status       string    `json:"status"`
	NotAfter     time.Time `json:"not_after"`
	IsRevoked    bool      `json:"is_revoked"`
	IsKeyless    bool      `json:"is_keyless"`
	Skid         string    `json:"skid"`
	Akid         string    `json:"akid"`
	IssuerID     string    `json:"issuer_id"`
	KeyID        string    `json:"key_id"`
	KeyAlgorithm string    `json:"key_algorithm"`
	CreatedAt    time.Time `json:"created_at"`
}

// DiffResult carries the two compared names and their structural differences.
type DiffResult struct {
	Name1 string          `json:"name1"`
	Name2 string          `json:"name2"`
	Diffs []pki.FieldDiff `json:"diffs"`
}

// ExportRequest describes a single-artifact export to render.
type ExportRequest struct {
	ID     string `json:"id"`
	Format string `json:"format"`
	// TrustOnly exports only the CA trust chain, excluding the leaf certificate.
	TrustOnly bool `json:"trust_only"`
}

// ExportBundleRequest describes a certificate + key bundle export to render.
type ExportBundleRequest struct {
	ID         string `json:"id"`
	Format     string `json:"format"`
	PassPhrase string `json:"pass_phrase"`
}

// ValidityFromTTL converts a human TTL such as "24h" into an explicit
// NotBefore/NotAfter window. CLI commands use this to translate their TTL flag.
func ValidityFromTTL(ttl string) (time.Time, time.Time, error) {
	hours, err := util.ParseTTLToHours(ttl)
	if err != nil {
		return time.Time{}, time.Time{}, pkgerr.Validation("invalid TTL value: %v", err)
	}
	now := time.Now().UTC()
	return now, now.Add(time.Duration(hours) * time.Hour), nil
}

// resolveValidity validates an explicit certificate validity window.
func resolveValidity(notBefore, notAfter time.Time) (int, *time.Time, *time.Time, error) {
	if notAfter.IsZero() {
		return 0, nil, nil, pkgerr.Validation("not_after is required")
	}
	start := time.Now().UTC()
	var nb *time.Time
	if !notBefore.IsZero() {
		t := notBefore.UTC()
		nb = &t
		start = t
	}
	na := notAfter.UTC()
	if !na.After(start) {
		return 0, nil, nil, pkgerr.Validation("not_after must be after not_before")
	}
	duration := na.Sub(start)
	hours := int(duration / time.Hour)
	if duration%time.Hour != 0 {
		hours++
	}
	return hours, nb, &na, nil
}

// IssueCertificate issues a Root CA, Intermediate CA, or Leaf certificate and
// persists it.
func (s *Service) IssueCertificate(ctx context.Context, req IssueRequest) (created sqlc.Certificate, retErr error) {
	tpl, tplSANs, err := s.loadTemplate(ctx, req.TemplateID)
	if err != nil {
		return sqlc.Certificate{}, err
	}
	if err := applyIssueTemplate(&req, tpl, tplSANs); err != nil {
		return sqlc.Certificate{}, err
	}
	templateID := ""
	if tpl != nil {
		templateID = tpl.ID
	}

	hours, notBefore, notAfter, err := resolveValidity(req.NotBefore, req.NotAfter)
	if err != nil {
		return sqlc.Certificate{}, err
	}

	dbKey, autoKey, err := s.resolveKey(ctx, req.KeyID, req.Subject.CommonName, req.Type, req.KeyType)
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Wrap(pkgerr.KindValidation, err, "failed to resolve key for certificate")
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
		return sqlc.Certificate{}, wrapError(err, "failed to decrypt or parse key")
	}

	var parentCert *x509.Certificate
	var parentKey any
	var issuerSerial, issuerID string
	var issuerAncestors []*x509.Certificate

	if req.Type != pki.TypeRootCA {
		parentCert, parentKey, issuerSerial, issuerID, err = s.resolveIssuer(ctx, req.IssuerID)
		if err != nil {
			return sqlc.Certificate{}, err
		}
		issuerAncestors, err = s.issuerAncestors(ctx, parentCert)
		if err != nil {
			return sqlc.Certificate{}, err
		}
	}

	keyUsages, err := crypto.ParseKeyUsages(req.KeyUsages)
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Validation("invalid key usage: %v", err)
	}
	extKeyUsages, err := crypto.ParseExtKeyUsages(req.ExtKeyUsages)
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Validation("invalid extended key usage: %v", err)
	}

	cert, err := pki.IssueCertificate(pki.CertOptions{
		Type:       req.Type,
		Subject:    req.Subject,
		SANs:       req.SANs,
		TTLInHours: hours,
		NotBefore:  notBefore,
		NotAfter:   notAfter,
		KeyPair: &pki.KeyPair{
			PrivateKey: privateKey,
			PublicKey:  publicKey,
		},
		ParentCert:      parentCert,
		ParentKey:       parentKey,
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

	err = store.RunInTx(ctx, s.db, func(txQuerier sqlc.Querier) error {
		var txErr error
		created, txErr = s.storeCertificate(ctx, txQuerier, cert, req.Type, dbKey.ID, templateID, issuerSerial, issuerID)
		return txErr
	})
	if err != nil {
		retErr = wrapError(err, "transaction failed, data rolled back")
		return sqlc.Certificate{}, retErr
	}
	issueDetails := map[string]any{
		"common_name": created.CommonName,
		"type":        created.Type,
		"serial":      created.SerialNumber,
	}
	if templateID != "" {
		issueDetails["template_id"] = templateID
	}
	s.audit(ctx, AuditEventCertificateIssued, AuditEntityCertificate, created.ID, issueDetails)
	logger.Debug("certificate issued", "id", created.ID, "common_name", created.CommonName, "type", created.Type)
	return created, nil
}

// ListCertificates returns certificates matching the given filters.
func (s *Service) ListCertificates(ctx context.Context, req ListCertificatesRequest) ([]CertificateSummary, error) {
	statusFilter := sql.NullString{String: req.Status, Valid: req.Status != ""}
	typeFilter := sql.NullString{String: req.Type, Valid: req.Type != ""}
	search := strings.TrimSpace(req.Search)
	searchFilter := sql.NullString{String: search, Valid: search != ""}

	var summaries []CertificateSummary

	if req.Limit == 0 && req.Offset == 0 {
		certs, err := s.q.ListAllCertificates(ctx, sqlc.ListAllCertificatesParams{
			Status: statusFilter,
			Type:   typeFilter,
			Search: searchFilter,
		})
		if err != nil {
			return nil, dbError("certificates", err)
		}
		for _, c := range certs {
			summaries = append(summaries, CertificateSummary{
				ID:           c.ID,
				SerialNumber: c.SerialNumber,
				CommonName:   c.CommonName,
				Type:         c.Type,
				Status:       c.Status,
				NotAfter:     c.NotAfter,
				IsRevoked:    c.IsRevoked.Valid && c.IsRevoked.Int64 == 1,
				IsKeyless:    !c.KeyID.Valid || c.KeyID.String == "",
				Skid:         c.Skid,
				Akid:         c.Akid,
				IssuerID:     c.IssuerID.String,
				KeyID:        c.KeyID.String,
				KeyAlgorithm: c.KeyAlgorithm.String,
				CreatedAt:    c.CreatedAt,
			})
		}
		return summaries, nil
	}

	certs, err := s.q.ListCertificates(ctx, sqlc.ListCertificatesParams{
		Status: statusFilter,
		Type:   typeFilter,
		Search: searchFilter,
		Limit:  int64(req.Limit),
		Offset: int64(req.Offset),
	})
	if err != nil {
		return nil, dbError("certificates", err)
	}
	for _, c := range certs {
		summaries = append(summaries, CertificateSummary{
			ID:           c.ID,
			SerialNumber: c.SerialNumber,
			CommonName:   c.CommonName,
			Type:         c.Type,
			Status:       c.Status,
			NotAfter:     c.NotAfter,
			IsRevoked:    c.IsRevoked.Valid && c.IsRevoked.Int64 == 1,
			IsKeyless:    !c.KeyID.Valid || c.KeyID.String == "",
			Skid:         c.Skid,
			Akid:         c.Akid,
			IssuerID:     c.IssuerID.String,
			KeyID:        c.KeyID.String,
			KeyAlgorithm: c.KeyAlgorithm.String,
			CreatedAt:    c.CreatedAt,
		})
	}
	return summaries, nil
}

// GetCertificate returns the raw stored record for a certificate.
func (s *Service) GetCertificate(ctx context.Context, id string) (sqlc.Certificate, error) {
	rec, err := s.getCertificateRecord(ctx, id)
	if err != nil {
		return sqlc.Certificate{}, dbError("certificate", err)
	}
	if rec.Status != "REVOKED" && time.Now().After(rec.NotAfter) {
		rec.Status = "EXPIRED"
	}
	return rec, nil
}

// GetCertificateSerialNumber returns the serial number of a stored certificate.
func (s *Service) GetCertificateSerialNumber(ctx context.Context, id string) (string, error) {
	serial, err := s.q.GetCertificateSerialNumberByID(ctx, id)
	if err != nil {
		return "", dbError("certificate", err)
	}
	return serial, nil
}

// GetParsedCertificate returns the parsed X.509 certificate for a stored record.
func (s *Service) GetParsedCertificate(ctx context.Context, id string) (*x509.Certificate, error) {
	rec, err := s.getCertificateRecord(ctx, id)
	if err != nil {
		return nil, dbError("certificate", err)
	}
	cert, err := parseCertificateRecord(rec)
	if err != nil {
		return nil, pkgerr.Internal(err, "failed to parse certificate")
	}
	return cert, nil
}

// RevokeOptions configures certificate revocation details.
type RevokeOptions struct {
	Reason         string     `json:"reason"`
	InvalidityDate *time.Time `json:"invalidity_date,omitempty"`
}

// RevokeCertificate marks a certificate as revoked with the given reason.
func (s *Service) RevokeCertificate(ctx context.Context, id string, reason string) error {
	return s.RevokeCertificateWithOptions(ctx, id, RevokeOptions{Reason: reason})
}

// RevokeCertificateWithOptions marks a certificate as revoked with the given
// reason and optional invalidity date. When crl.auto_generate_on_revoke is
// true, a new CRL for the issuer is generated immediately after the revocation
// commits (documented two-step: the revocation is durable even if the
// subsequent CRL generation fails).
func (s *Service) RevokeCertificateWithOptions(ctx context.Context, id string, opts RevokeOptions) error {
	dbCert, err := s.getCertificateRecord(ctx, id)
	if err != nil {
		return dbError("certificate", err)
	}

	if dbCert.IsRevoked.Int64 == 1 {
		return pkgerr.Conflict("certificate with ID %s is already revoked", id)
	}

	revReasonCode, err := crypto.ParseRevocationReason(opts.Reason)
	if err != nil {
		return pkgerr.Validation("invalid revocation reason: %v", err)
	}
	var invalidityDate sql.NullTime
	if opts.InvalidityDate != nil {
		if opts.InvalidityDate.IsZero() {
			return pkgerr.Validation("invalidity date cannot be zero")
		}
		if opts.InvalidityDate.After(time.Now().Add(24 * time.Hour)) {
			return pkgerr.Validation("invalidity date cannot be in the future")
		}
		invalidityDate = sql.NullTime{Time: opts.InvalidityDate.UTC(), Valid: true}
	}

	_, err = s.q.RevokeCertificate(ctx, sqlc.RevokeCertificateParams{
		Status:           "REVOKED",
		IsRevoked:        sql.NullInt64{Int64: 1, Valid: true},
		RevocationTime:   sql.NullTime{Time: time.Now().UTC(), Valid: true},
		RevocationReason: sql.NullInt64{Int64: int64(revReasonCode), Valid: true},
		InvalidityDate:   invalidityDate,
		SerialNumber:     dbCert.SerialNumber,
	})
	if err != nil {
		return dbError("certificate", err)
	}
	auditDetails := map[string]any{"reason": opts.Reason}
	if invalidityDate.Valid {
		auditDetails["invalidity_date"] = invalidityDate.Time.Format(time.RFC3339)
	}
	s.audit(ctx, AuditEventCertificateRevoked, AuditEntityCertificate, id, auditDetails)
	logger.Debug("certificate revoked", "id", id, "reason", opts.Reason)

	autoCRL, err := s.GetSetting(ctx, SettingCRLAutoGenerateOnRevoke)
	if err != nil {
		return wrapError(err, "certificate revoked, but failed to read automatic CRL setting")
	}
	if strings.EqualFold(strings.TrimSpace(autoCRL), "true") && dbCert.IssuerID.Valid && dbCert.IssuerID.String != "" {
		if _, err := s.generateCRL(ctx, GenerateCRLRequest{IssuerID: dbCert.IssuerID.String}, AuditSourceSystem); err != nil {
			// Revocation is already committed. Do not return an error that would
			// make callers retry and receive an "already revoked" conflict;
			// record the auto-CRL failure for diagnostics instead.
			logger.Warn("automatic CRL generation failed", "certificate_id", id, "issuer_id", dbCert.IssuerID.String, "error", err)
			s.auditWithSource(ctx, AuditSourceSystem, AuditEventCRLAutoGenFailed, AuditEntityCertificate, id, map[string]any{
				"issuer_id": dbCert.IssuerID.String,
				"error":     err.Error(),
			})
		}
	}
	return nil
}

// RotateCertificate issues a replacement certificate with a new key pair and
// revokes the previous one atomically.
func (s *Service) RotateCertificate(ctx context.Context, req RotateRequest) (created sqlc.Certificate, retErr error) {
	dbCert, err := s.getCertificateRecord(ctx, req.ID)
	if err != nil {
		return sqlc.Certificate{}, dbError("certificate", err)
	}
	cert, err := parseCertificateRecord(dbCert)
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Internal(err, "failed to parse certificate")
	}

	certType := pki.CertType(dbCert.Type)

	tpl, _, err := s.loadTemplate(ctx, req.TemplateID)
	if err != nil {
		return sqlc.Certificate{}, err
	}
	templateID := dbCert.TemplateID.String
	if tpl != nil {
		templateID = tpl.ID
	}

	keyType := strings.TrimSpace(req.KeyType)
	if keyType == "" && req.KeyID == "" {
		if tpl != nil && strings.TrimSpace(tpl.KeyAlgorithm) != "" {
			keyType = tpl.KeyAlgorithm
		} else {
			keyType = originalKeyType(ctx, s, dbCert, cert)
		}
	}
	keyPair, autoKey, err := s.resolveKey(ctx, req.KeyID, cert.Subject.CommonName, certType, keyType)
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Wrap(pkgerr.KindInternal, err, "failed to resolve key for rotated certificate")
	}
	if autoKey {
		defer func() {
			if retErr != nil {
				_ = s.q.DeleteKeyByID(ctx, keyPair.ID)
			}
		}()
	}
	privateKey, publicKey, err := parseKeyRecord(keyPair)
	if err != nil {
		return sqlc.Certificate{}, wrapError(err, "failed to parse keys")
	}

	if dbCert.IsRevoked.Valid && dbCert.IsRevoked.Int64 == 1 {
		return sqlc.Certificate{}, pkgerr.Validation("failed to rotate certificate: certificate is revoked")
	}

	var issuerCert *x509.Certificate
	var issuerPrivateKey any
	var issuerSerial, issuerID string
	var issuerAncestors []*x509.Certificate

	if certType != pki.TypeRootCA {
		if req.IssuerID == "" {
			return sqlc.Certificate{}, pkgerr.Validation("issuer ID is required when rotating Intermediate or Leaf certificates")
		}
		issuerCert, issuerPrivateKey, issuerSerial, issuerID, err = s.resolveIssuer(ctx, req.IssuerID)
		if err != nil {
			return sqlc.Certificate{}, err
		}
		if time.Now().After(issuerCert.NotAfter) {
			return sqlc.Certificate{}, pkgerr.Validation("failed to rotate certificate: specified issuer (ID: %s) has expired", req.IssuerID)
		}
		issuerAncestors, err = s.issuerAncestors(ctx, issuerCert)
		if err != nil {
			return sqlc.Certificate{}, err
		}
	}

	var pathLen *int
	if certType == pki.TypeIntermediate {
		if cert.MaxPathLenZero {
			zero := 0
			pathLen = &zero
		} else if cert.MaxPathLen > 0 {
			pl := cert.MaxPathLen
			pathLen = &pl
		}
	}
	if tpl != nil && tpl.PathLength.Valid {
		v := int(tpl.PathLength.Int64)
		pathLen = &v
	}

	ttlHours := int(cert.NotAfter.Sub(cert.NotBefore).Hours())
	if strings.TrimSpace(req.TTL) != "" {
		parsed, err := util.ParseTTLToHours(req.TTL)
		if err != nil {
			return sqlc.Certificate{}, pkgerr.Validation("invalid TTL value: %v", err)
		}
		ttlHours = parsed
	} else if tpl != nil && tpl.ValidityHours > 0 {
		ttlHours = int(tpl.ValidityHours)
	}

	keyUsageRaw := crypto.MarshalKeyUsage(cert.KeyUsage)
	extKeyUsageRaw := crypto.MarshalExtKeyUsages(cert.ExtKeyUsage)
	crlDPs := cert.CRLDistributionPoints
	ocspURLs := cert.OCSPServer
	caIssuerURLs := cert.IssuingCertificateURL
	nameConstraints := nameConstraintsFromCert(cert)
	policyOIDs := policyOIDsFromCert(cert)
	inhibitAnyPolicy := inhibitAnyPolicyFromCert(cert)
	if tpl != nil {
		if strings.TrimSpace(tpl.KeyUsage.String) != "" {
			keyUsageRaw = util.SplitCSV(tpl.KeyUsage.String)
		}
		if strings.TrimSpace(tpl.ExtendedKeyUsage.String) != "" {
			extKeyUsageRaw = util.SplitCSV(tpl.ExtendedKeyUsage.String)
		}
		if strings.TrimSpace(tpl.CrlDistributionPoints.String) != "" {
			crlDPs = util.SplitCSV(tpl.CrlDistributionPoints.String)
		}
		if strings.TrimSpace(tpl.OcspUrls.String) != "" {
			ocspURLs = util.SplitCSV(tpl.OcspUrls.String)
		}
		if strings.TrimSpace(tpl.CaIssuerUrls.String) != "" {
			caIssuerURLs = util.SplitCSV(tpl.CaIssuerUrls.String)
		}
		if nc := nameConstraintsFromTemplate(tpl); nc != nil {
			nameConstraints = nc
		}
		if oids := policyOIDsFromTemplate(tpl); len(oids) > 0 {
			policyOIDs = oids
		}
		if v := inhibitAnyPolicyFromTemplate(tpl); v != nil {
			inhibitAnyPolicy = v
		}
	}
	keyUsages, err := crypto.ParseKeyUsages(keyUsageRaw)
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Internal(err, "failed to map existing key usage")
	}
	extKeyUsages, err := crypto.ParseExtKeyUsages(extKeyUsageRaw)
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Internal(err, "failed to map existing extended key usage")
	}

	newCert, err := pki.IssueCertificate(pki.CertOptions{
		Type:    certType,
		Subject: cert.Subject,
		SANs: pki.SANs{
			DNSNames:       cert.DNSNames,
			EmailAddresses: cert.EmailAddresses,
			IPAddresses:    cert.IPAddresses,
			URIs:           cert.URIs,
		},
		TTLInHours: ttlHours,
		KeyPair: &pki.KeyPair{
			PrivateKey: privateKey,
			PublicKey:  publicKey,
		},
		ParentCert:      issuerCert,
		ParentKey:       issuerPrivateKey,
		IssuerAncestors: issuerAncestors,
		Usages: &pki.KeyUsageConfig{
			KeyUsages:    keyUsages,
			ExtKeyUsages: extKeyUsages,
		},
		PathLen:               pathLen,
		CRLDistributionPoints: crlDPs,
		OCSPURLs:              ocspURLs,
		CAIssuerURLs:          caIssuerURLs,
		NameConstraints:       nameConstraints,
		PolicyOIDs:            policyOIDs,
		InhibitAnyPolicy:      inhibitAnyPolicy,
	})
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Validation("failed to issue rotated certificate: %v", err)
	}

	err = store.RunInTx(ctx, s.db, func(txQuerier sqlc.Querier) error {
		var txErr error
		created, txErr = s.storeCertificate(ctx, txQuerier, newCert, certType, keyPair.ID, templateID, issuerSerial, issuerID)
		if txErr != nil {
			return wrapError(txErr, "failed to insert new rotated certificate")
		}

		_, txErr = txQuerier.UpdateCertificate(ctx, sqlc.UpdateCertificateParams{
			Status:           sql.NullString{String: "REVOKED", Valid: true},
			IsRevoked:        sql.NullInt64{Int64: 1, Valid: true},
			RevocationTime:   sql.NullTime{Time: time.Now(), Valid: true},
			RevocationReason: sql.NullInt64{Int64: 4, Valid: true},
			SerialNumber:     dbCert.SerialNumber,
		})
		if txErr != nil {
			return dbError("certificate", txErr)
		}

		if txErr = txQuerier.SetCertificateRenewal(ctx, sqlc.SetCertificateRenewalParams{
			SupersededByID: sql.NullString{String: created.ID, Valid: true},
			ID:             dbCert.ID,
		}); txErr != nil {
			return dbError("certificate", txErr)
		}
		if txErr = txQuerier.SetCertificateRenewal(ctx, sqlc.SetCertificateRenewalParams{
			RenewedFromID: sql.NullString{String: dbCert.ID, Valid: true},
			ID:            created.ID,
		}); txErr != nil {
			return dbError("certificate", txErr)
		}

		return nil
	})
	if err != nil {
		retErr = wrapError(err, "transaction failed, data rolled back")
		return sqlc.Certificate{}, retErr
	}
	s.audit(ctx, AuditEventCertificateRotated, AuditEntityCertificate, created.ID, map[string]any{"previous_id": dbCert.ID})
	logger.Debug("certificate rotated", "id", created.ID, "previous_id", dbCert.ID)
	return created, nil
}

// DeleteCertificate removes a certificate from the database.
func (s *Service) DeleteCertificate(ctx context.Context, id string) error {
	dbCert, err := s.getCertificateRecord(ctx, id)
	if err != nil {
		return dbError("certificate", err)
	}

	dependents, err := s.q.CountCertificatesByIssuerSerialNumber(ctx, sql.NullString{String: dbCert.SerialNumber, Valid: true})
	if err != nil {
		return dbError("certificate dependents", err)
	}
	byID, err := s.q.CountCertificatesByIssuerID(ctx, sql.NullString{String: dbCert.ID, Valid: true})
	if err != nil {
		return dbError("certificate dependents", err)
	}
	dependents += byID
	if dependents > 0 {
		return pkgerr.InUse("cannot delete certificate: it is the issuer of %d certificate(s)", dependents)
	}
	crls, err := s.q.CountCRLsByIssuerID(ctx, dbCert.ID)
	if err != nil {
		return dbError("certificate dependents", err)
	}
	if crls > 0 {
		return pkgerr.InUse("cannot delete certificate: %d CRL(s) reference it as issuer", crls)
	}
	csrs, err := s.q.CountCSRsByCertificateID(ctx, sql.NullString{String: dbCert.ID, Valid: true})
	if err != nil {
		return dbError("certificate dependents", err)
	}
	if csrs > 0 {
		return pkgerr.InUse("cannot delete certificate: %d CSR(s) reference it", csrs)
	}

	if err := s.q.DeleteCertificateByID(ctx, id); err != nil {
		return dbError("certificate", err)
	}
	s.audit(ctx, AuditEventCertificateDeleted, AuditEntityCertificate, id, map[string]any{"serial": dbCert.SerialNumber})
	logger.Debug("certificate deleted", "id", id)
	return nil
}

// VerifyCertificateChain builds and cryptographically verifies the trust chain
// for a certificate, returning the ordered chain (leaf first).
func (s *Service) VerifyCertificateChain(ctx context.Context, id string) ([]*x509.Certificate, error) {
	cert, err := s.GetParsedCertificate(ctx, id)
	if err != nil {
		return nil, err
	}

	var chain []*x509.Certificate

	if cert.Subject.String() == cert.Issuer.String() {
		if err := cert.CheckSignatureFrom(cert); err != nil {
			return nil, pkgerr.Validation("root certificate self-signature verification failed: %v", err)
		}
		now := time.Now()
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return nil, pkgerr.Validation("root certificate is outside its validity period")
		}
		chain = []*x509.Certificate{cert}
	} else {
		parents, err := s.buildChain(ctx, cert)
		if err != nil {
			return nil, err
		}
		chain = append([]*x509.Certificate{cert}, parents...)
	}

	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	roots.AddCert(chain[len(chain)-1])
	if len(chain) > 2 {
		for _, parent := range chain[1 : len(chain)-1] {
			intermediates.AddCert(parent)
		}
	}

	if _, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, pkgerr.Validation("trust chain verification failed: %v", err)
	}

	for i := 0; i < len(chain)-1; i++ {
		issuerDB, err := s.findIssuerForCertificate(ctx, chain[i])
		if err != nil {
			return nil, wrapError(err, "failed to resolve issuer for revocation check")
		}
		crlRow, err := s.q.GetLatestCRL(ctx, issuerDB.ID)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, dbError("issuer CRL", err)
		}
		crl, err := crypto.ParseCRL([]byte(crlRow.CrlPem))
		if err != nil {
			return nil, pkgerr.Internal(err, "failed to parse issuer CRL")
		}
		if err := crl.CheckSignatureFrom(chain[i+1]); err != nil {
			return nil, pkgerr.Validation("issuer CRL signature verification failed: %v", err)
		}
		now := time.Now()
		if now.Before(crl.ThisUpdate) {
			return nil, pkgerr.Validation("issuer CRL is not valid yet")
		}
		if crl.NextUpdate.IsZero() || now.After(crl.NextUpdate) {
			return nil, pkgerr.Validation("issuer CRL is expired")
		}
		if serialRevoked(crl, chain[i].SerialNumber) {
			return nil, pkgerr.Validation("certificate %s is revoked", chain[i].Subject.CommonName)
		}
	}

	return chain, nil
}

func serialRevoked(crl *x509.RevocationList, serial *big.Int) bool {
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(serial) == 0 {
			return true
		}
	}
	return false
}

// ValidateCertificate runs structural and policy checks on a stored certificate.
func (s *Service) ValidateCertificate(ctx context.Context, id string) (pki.ValidationResult, error) {
	cert, err := s.GetParsedCertificate(ctx, id)
	if err != nil {
		return pki.ValidationResult{}, err
	}
	return pki.ValidateCertificate(cert), nil
}

// DiffCertificates compares two stored certificates.
func (s *Service) DiffCertificates(ctx context.Context, id1, id2 string) (DiffResult, error) {
	cert1, err := s.GetParsedCertificate(ctx, id1)
	if err != nil {
		return DiffResult{}, err
	}
	cert2, err := s.GetParsedCertificate(ctx, id2)
	if err != nil {
		return DiffResult{}, err
	}

	return DiffResult{
		Name1: cert1.Subject.CommonName,
		Name2: cert2.Subject.CommonName,
		Diffs: pki.CompareCertificates(cert1, cert2),
	}, nil
}

// RenderCertificate builds a single certificate export artifact in PEM or DER.
func (s *Service) RenderCertificate(ctx context.Context, req ExportRequest) (export.Artifact, error) {
	dbCert, err := s.getCertificateRecord(ctx, req.ID)
	if err != nil {
		return export.Artifact{}, dbError("certificate", err)
	}

	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = "pem"
	}

	var data []byte
	var ext string
	var mime string
	switch format {
	case "pem":
		ext = ".pem"
		mime = "application/x-pem-file"
		data = []byte(dbCert.CertificatePem)
	case "der":
		ext = ".der"
		mime = "application/pkix-cert"
		block, _ := pem.Decode([]byte(dbCert.CertificatePem))
		if block == nil {
			return export.Artifact{}, pkgerr.Internal(errors.New("decode failed"), "failed to decode PEM formatted certificate into DER")
		}
		data = block.Bytes
	default:
		return export.Artifact{}, pkgerr.Unsupported("unsupported format %q: expected 'pem' or 'der'", req.Format)
	}

	filename := export.DefaultFilename(util.ToSnakeCase(dbCert.CommonName), ext)
	logger.Debug("certificate rendered for export", "id", dbCert.ID, "format", format)
	return export.Artifact{Filename: filename, Content: data, Mode: 0o600, Format: format, MimeType: mime}, nil
}

// RenderCertificateChain builds a certificate chain export artifact in PEM or
// PKCS#7 format. By default the full chain, including the leaf certificate, is
// included. When req.TrustOnly is set, only the CA trust chain is included.
func (s *Service) RenderCertificateChain(ctx context.Context, req ExportRequest) (export.Artifact, error) {
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = "pem"
	}
	ext := ".pem"
	mime := "application/x-pem-file"
	switch format {
	case "pem":
	case "pkcs7":
		ext = ".p7b"
		mime = "application/pkcs7-mime"
	default:
		return export.Artifact{}, pkgerr.Unsupported("unsupported chain format %q: expected 'pem' or 'pkcs7'", req.Format)
	}

	dbCert, err := s.getCertificateRecord(ctx, req.ID)
	if err != nil {
		return export.Artifact{}, dbError("certificate", err)
	}
	cert, err := parseCertificateRecord(dbCert)
	if err != nil {
		return export.Artifact{}, pkgerr.Internal(err, "failed to parse certificate")
	}

	chain, err := s.buildChain(ctx, cert)
	if err != nil {
		return export.Artifact{}, err
	}

	leaf := cert
	nameSuffix := "_fullchain"
	if req.TrustOnly {
		leaf = nil
		nameSuffix = "_ca_trust"
	}

	var data []byte
	if format == "pkcs7" {
		data, err = pki.GetPKCS7Chain(leaf, chain)
	} else {
		data, err = pki.GetPEMChain(leaf, chain)
	}
	if err != nil {
		return export.Artifact{}, pkgerr.Internal(err, "failed to encode certificate chain")
	}

	defaultFileName := util.SanitizeFilename(cert.Subject.CommonName, "chain") + nameSuffix
	filename := export.DefaultFilename(util.ToSnakeCase(defaultFileName), ext)
	logger.Debug("certificate chain rendered for export", "id", dbCert.ID, "format", format)
	return export.Artifact{Filename: filename, Content: data, Mode: 0o600, Format: format, MimeType: mime}, nil
}

// RenderCertificateBundle builds a certificate + private key bundle export
// artifact in PKCS#12 or PEM format.
func (s *Service) RenderCertificateBundle(ctx context.Context, req ExportBundleRequest) (export.Artifact, error) {
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = "pkcs12"
	}
	ext := ".p12"
	mime := "application/x-pkcs12"
	switch format {
	case "pkcs12":
	case "pem":
		ext = ".pem"
		mime = "application/x-pem-file"
	default:
		return export.Artifact{}, pkgerr.Unsupported("unsupported bundle format %q: expected 'pkcs12' or 'pem'", req.Format)
	}

	dbCert, err := s.getCertificateRecord(ctx, req.ID)
	if err != nil {
		return export.Artifact{}, dbError("certificate", err)
	}
	cert, err := parseCertificateRecord(dbCert)
	if err != nil {
		return export.Artifact{}, pkgerr.Internal(err, "failed to parse certificate")
	}

	if !dbCert.KeyID.Valid || dbCert.KeyID.String == "" {
		return export.Artifact{}, pkgerr.Unsupported("certificate has no associated stored key bundle")
	}
	keyRecord, err := s.q.GetKeyByID(ctx, dbCert.KeyID.String)
	if err != nil {
		return export.Artifact{}, dbError("key", err)
	}
	privateKey, _, err := parseKeyRecord(keyRecord)
	if err != nil {
		return export.Artifact{}, wrapError(err, "failed to decrypt or parse key")
	}

	chain, err := s.buildChain(ctx, cert)
	if err != nil {
		return export.Artifact{}, err
	}

	var data []byte
	if format == "pkcs12" {
		data, err = pkcs12.Modern.Encode(privateKey, cert, chain, req.PassPhrase)
		if err != nil {
			return export.Artifact{}, pkgerr.Internal(err, "failed to encode PKCS#12 bundle")
		}
	} else {
		data, err = pki.GetPEMBundle(privateKey, cert, chain)
		if err != nil {
			return export.Artifact{}, pkgerr.Internal(err, "failed to encode PEM bundle")
		}
	}

	defaultFileName := util.SanitizeFilename(cert.Subject.CommonName, "bundle") + "_bundle"
	filename := export.DefaultFilename(util.ToSnakeCase(defaultFileName), ext)
	logger.Debug("certificate bundle rendered for export", "id", dbCert.ID, "format", format)
	return export.Artifact{Filename: filename, Content: data, Mode: 0o600, Format: format, MimeType: mime}, nil
}

func originalKeyType(ctx context.Context, s *Service, dbCert sqlc.Certificate, cert *x509.Certificate) string {
	if dbCert.KeyID.Valid && dbCert.KeyID.String != "" {
		if rec, err := s.q.GetKeyByID(ctx, dbCert.KeyID.String); err == nil && strings.TrimSpace(rec.Algorithm) != "" {
			return strings.TrimSpace(rec.Algorithm)
		}
	}
	if name := keyAlgorithmName(cert.PublicKey); name != "" {
		return name
	}
	return string(pki.ED25519)
}
