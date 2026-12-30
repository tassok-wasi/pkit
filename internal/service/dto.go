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
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/internal/util"
)

// SAN is a GUI-safe subject alternative name entry.
type SAN struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// KeyDetail is the GUI-safe key representation. It never contains private-key
// material; privileged export/read methods are explicit opt-ins.
type KeyDetail struct {
	ID                   string     `json:"id"`
	Name                 string     `json:"name"`
	Algorithm            string     `json:"algorithm"`
	KeyType              string     `json:"key_type"`
	KeySize              *int       `json:"key_size,omitempty"`
	Curve                string     `json:"curve"`
	PublicKeyFingerprint string     `json:"public_key_fingerprint"`
	Status               string     `json:"status"`
	StatusChangedAt      *time.Time `json:"status_changed_at,omitempty"`
	PublicKeyPEM         string     `json:"public_key_pem"`
	HasPrivateKey        bool       `json:"has_private_key"`
	CreatedAt            time.Time  `json:"created_at"`
}

// CertificateDetail is the GUI-safe certificate representation without heavy
// PEM payloads.
type CertificateDetail struct {
	ID                      string     `json:"id"`
	SerialNumber            string     `json:"serial_number"`
	CommonName              string     `json:"common_name"`
	Type                    string     `json:"type"`
	Status                  string     `json:"status"`
	KeyID                   string     `json:"key_id"`
	IsKeyless               bool       `json:"is_keyless"`
	TemplateID              string     `json:"template_id"`
	IssuerID                string     `json:"issuer_id"`
	IssuerSerialNumber      string     `json:"issuer_serial_number"`
	Organization            string     `json:"organization"`
	OrganizationalUnit      string     `json:"organizational_unit"`
	Locality                string     `json:"locality"`
	Province                string     `json:"province"`
	Country                 string     `json:"country"`
	KeyAlgorithm            string     `json:"key_algorithm"`
	KeySize                 *int       `json:"key_size,omitempty"`
	Curve                   string     `json:"curve"`
	SignatureAlgorithm      string     `json:"signature_algorithm"`
	IsCA                    bool       `json:"is_ca"`
	PathLength              *int       `json:"path_length,omitempty"`
	KeyUsage                []string   `json:"key_usage"`
	ExtendedKeyUsage        []string   `json:"extended_key_usage"`
	RenewedFromID           string     `json:"renewed_from_id"`
	SupersededByID          string     `json:"superseded_by_id"`
	SKID                    string     `json:"skid"`
	AKID                    string     `json:"akid"`
	NotBefore               time.Time  `json:"not_before"`
	NotAfter                time.Time  `json:"not_after"`
	IsRevoked               bool       `json:"is_revoked"`
	RevocationReason        *int       `json:"revocation_reason,omitempty"`
	RevocationTime          *time.Time `json:"revocation_time,omitempty"`
	InvalidityDate          *time.Time `json:"invalidity_date,omitempty"`
	CRLDistributionPoints   []string   `json:"crl_distribution_points"`
	OCSPURLs                []string   `json:"ocsp_urls"`
	CAIssuerURLs            []string   `json:"ca_issuer_urls"`
	PermittedDNSDomains     []string   `json:"permitted_dns_domains"`
	ExcludedDNSDomains      []string   `json:"excluded_dns_domains"`
	PermittedIPRanges       []string   `json:"permitted_ip_ranges"`
	ExcludedIPRanges        []string   `json:"excluded_ip_ranges"`
	PermittedEmailAddresses []string   `json:"permitted_email_addresses"`
	ExcludedEmailAddresses  []string   `json:"excluded_email_addresses"`
	PermittedURIDomains     []string   `json:"permitted_uri_domains"`
	ExcludedURIDomains      []string   `json:"excluded_uri_domains"`
	PolicyOIDs              []string   `json:"policy_oids"`
	InhibitAnyPolicy        *int       `json:"inhibit_any_policy,omitempty"`
	SANs                    []SAN      `json:"sans"`
	CreatedAt               time.Time  `json:"created_at"`
}

// CSRDetail is the GUI-safe CSR representation including SANs and review data,
// without the CSR PEM payload.
type CSRDetail struct {
	ID                   string     `json:"id"`
	CommonName           string     `json:"common_name"`
	KeyID                string     `json:"key_id"`
	Organization         string     `json:"organization"`
	OrganizationalUnit   string     `json:"organizational_unit"`
	Locality             string     `json:"locality"`
	Province             string     `json:"province"`
	Country              string     `json:"country"`
	KeyAlgorithm         string     `json:"key_algorithm"`
	PublicKeyFingerprint string     `json:"public_key_fingerprint"`
	Status               string     `json:"status"`
	IsExternal           bool       `json:"is_external"`
	CertificateID        string     `json:"certificate_id"`
	ReviewedAt           *time.Time `json:"reviewed_at,omitempty"`
	ReviewReason         string     `json:"review_reason"`
	SANs                 []SAN      `json:"sans"`
	CreatedAt            time.Time  `json:"created_at"`
}

// CertificatePage is a sorted, filtered, paginated certificate list response.
type CertificatePage struct {
	Items  []CertificateSummary `json:"items"`
	Total  int64                `json:"total"`
	Limit  int                  `json:"limit"`
	Offset int                  `json:"offset"`
}

// CSRPage is a sorted, filtered, paginated CSR list response.
type CSRPage struct {
	Items  []CSRSummary `json:"items"`
	Total  int64        `json:"total"`
	Limit  int          `json:"limit"`
	Offset int          `json:"offset"`
}

// KeyPage is a sorted, paginated key list response.
type KeyPage struct {
	Items  []KeySummary `json:"items"`
	Total  int64        `json:"total"`
	Limit  int          `json:"limit"`
	Offset int          `json:"offset"`
}

// CRLPage is a sorted, filtered, paginated CRL list response.
type CRLPage struct {
	Items  []CRLSummary `json:"items"`
	Total  int64        `json:"total"`
	Limit  int          `json:"limit"`
	Offset int          `json:"offset"`
}

// CRLEntryDetail is a GUI-safe CRL entry representation.
type CRLEntryDetail struct {
	CertificateID    string     `json:"certificate_id"`
	SerialNumber     string     `json:"serial_number"`
	RevocationReason *int       `json:"revocation_reason,omitempty"`
	RevocationTime   *time.Time `json:"revocation_time,omitempty"`
	InvalidityDate   *time.Time `json:"invalidity_date,omitempty"`
}

// CRLSummary is a GUI-safe CRL list row without PEM payload.
type CRLSummary struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	CRLNumber  int64     `json:"crl_number"`
	IssuerID   string    `json:"issuer_id"`
	ThisUpdate time.Time `json:"this_update"`
	NextUpdate time.Time `json:"next_update"`
	EntryCount int       `json:"entry_count"`
	CreatedAt  time.Time `json:"created_at"`
}

// CRLDetail is the GUI-safe CRL representation including its entries, without
// the CRL PEM payload.
type CRLDetail struct {
	CRLSummary
	Entries []CRLEntryDetail `json:"entries"`
}

// CertificateTemplateDetail is the GUI-safe certificate template representation.
type CertificateTemplateDetail struct {
	ID                      string    `json:"id"`
	Name                    string    `json:"name"`
	Description             string    `json:"description"`
	CertType                string    `json:"cert_type"`
	KeyAlgorithm            string    `json:"key_algorithm"`
	KeyUsage                string    `json:"key_usage"`
	ExtendedKeyUsage        string    `json:"extended_key_usage"`
	ValidityHours           int64     `json:"validity_hours"`
	PathLength              *int      `json:"path_length,omitempty"`
	IsCA                    bool      `json:"is_ca"`
	CommonName              string    `json:"common_name"`
	Organization            string    `json:"organization"`
	OrganizationalUnit      string    `json:"organizational_unit"`
	Locality                string    `json:"locality"`
	Province                string    `json:"province"`
	Country                 string    `json:"country"`
	CRLDistributionPoints   string    `json:"crl_distribution_points"`
	OCSPURLs                string    `json:"ocsp_urls"`
	CAIssuerURLs            string    `json:"ca_issuer_urls"`
	PermittedDNSDomains     string    `json:"permitted_dns_domains"`
	ExcludedDNSDomains      string    `json:"excluded_dns_domains"`
	PermittedIPRanges       string    `json:"permitted_ip_ranges"`
	ExcludedIPRanges        string    `json:"excluded_ip_ranges"`
	PermittedEmailAddresses string    `json:"permitted_email_addresses"`
	ExcludedEmailAddresses  string    `json:"excluded_email_addresses"`
	PermittedURIDomains     string    `json:"permitted_uri_domains"`
	ExcludedURIDomains      string    `json:"excluded_uri_domains"`
	PolicyOIDs              string    `json:"policy_oids"`
	InhibitAnyPolicy        *int      `json:"inhibit_any_policy,omitempty"`
	SANs                    []SAN     `json:"sans"`
	CreatedAt               time.Time `json:"created_at"`
	UpdatedAt               time.Time `json:"updated_at"`
}

// SettingDetail is the GUI-safe setting representation with typed metadata.
type SettingDetail struct {
	Key         string      `json:"key"`
	Value       string      `json:"value"`
	Type        SettingType `json:"type,omitempty"`
	Description string      `json:"description,omitempty"`
	IsDefault   bool        `json:"is_default"`
	UpdatedAt   time.Time   `json:"updated_at"`
}

// AuditEventDetail is the GUI-safe audit event representation with decoded
// JSON details.
type AuditEventDetail struct {
	ID         string         `json:"id"`
	OccurredAt time.Time      `json:"occurred_at"`
	EventType  string         `json:"event_type"`
	EntityType string         `json:"entity_type"`
	EntityID   string         `json:"entity_id"`
	Actor      string         `json:"actor"`
	Source     string         `json:"source"`
	Details    map[string]any `json:"details,omitempty"`
	DetailsRaw string         `json:"details_raw,omitempty"`
	PrevHash   string         `json:"prev_hash,omitempty"`
	EventHash  string         `json:"event_hash,omitempty"`
}

// splitCSV delegates to util.SplitCSV but returns a non-nil slice so DTO
// fields serialize as [] rather than null in JSON.
func splitCSV(value string) []string {
	if out := util.SplitCSV(value); out != nil {
		return out
	}
	return []string{}
}

func nonNilStrings(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	return append([]string(nil), values...)
}

func intPtrFromNullInt64(value sql.NullInt64) *int {
	if !value.Valid {
		return nil
	}
	v := int(value.Int64)
	return &v
}

func timePtrFromNullTime(value sql.NullTime) *time.Time {
	if !value.Valid {
		return nil
	}
	v := value.Time
	return &v
}

func sanDTOs(rows []sqlc.CertificateSan) []SAN {
	out := make([]SAN, 0, len(rows))
	for _, row := range rows {
		out = append(out, SAN{Kind: row.Kind, Value: row.Value})
	}
	return out
}

func csrSanDTOs(rows []sqlc.CsrSan) []SAN {
	out := make([]SAN, 0, len(rows))
	for _, row := range rows {
		out = append(out, SAN{Kind: row.Kind, Value: row.Value})
	}
	return out
}

func keyDetailFromRecord(rec sqlc.Key) KeyDetail {
	return KeyDetail{
		ID:                   rec.ID,
		Name:                 rec.Name,
		Algorithm:            rec.Algorithm,
		KeyType:              rec.KeyType.String,
		KeySize:              intPtrFromNullInt64(rec.KeySize),
		Curve:                rec.Curve.String,
		PublicKeyFingerprint: rec.PublicKeyFingerprint.String,
		Status:               rec.Status,
		StatusChangedAt:      timePtrFromNullTime(rec.StatusChangedAt),
		PublicKeyPEM:         rec.PublicKeyPem,
		HasPrivateKey:        rec.PrivateKeyPem != "",
		CreatedAt:            rec.CreatedAt,
	}
}

func (s *Service) certificateDetailFromRecord(ctx context.Context, rec sqlc.Certificate) (CertificateDetail, error) {
	sans, err := s.q.ListCertificateSANs(ctx, rec.ID)
	if err != nil {
		return CertificateDetail{}, dbError("certificate SANs", err)
	}
	status := rec.Status
	if status != "REVOKED" && time.Now().After(rec.NotAfter) {
		status = "EXPIRED"
	}
	var crlDistributionPoints, ocspURLs, caIssuerURLs []string
	var permittedDNS, excludedDNS, permittedIP, excludedIP, permittedEmail, excludedEmail, permittedURI, excludedURI, policyOIDs []string
	var inhibitAnyPolicy *int
	if parsed, err := parseCertificateRecord(rec); err == nil {
		crlDistributionPoints = nonNilStrings(parsed.CRLDistributionPoints)
		ocspURLs = nonNilStrings(parsed.OCSPServer)
		caIssuerURLs = nonNilStrings(parsed.IssuingCertificateURL)
		permittedDNS = nonNilStrings(parsed.PermittedDNSDomains)
		excludedDNS = nonNilStrings(parsed.ExcludedDNSDomains)
		for _, r := range parsed.PermittedIPRanges {
			permittedIP = append(permittedIP, r.String())
		}
		for _, r := range parsed.ExcludedIPRanges {
			excludedIP = append(excludedIP, r.String())
		}
		permittedIP = nonNilStrings(permittedIP)
		excludedIP = nonNilStrings(excludedIP)
		permittedEmail = nonNilStrings(parsed.PermittedEmailAddresses)
		excludedEmail = nonNilStrings(parsed.ExcludedEmailAddresses)
		permittedURI = nonNilStrings(parsed.PermittedURIDomains)
		excludedURI = nonNilStrings(parsed.ExcludedURIDomains)
		policyOIDs = nonNilStrings(policyOIDsFromCert(parsed))
		inhibitAnyPolicy = inhibitAnyPolicyFromCert(parsed)
	}
	return CertificateDetail{
		ID:                      rec.ID,
		SerialNumber:            rec.SerialNumber,
		CommonName:              rec.CommonName,
		Type:                    rec.Type,
		Status:                  status,
		KeyID:                   rec.KeyID.String,
		IsKeyless:               !rec.KeyID.Valid || rec.KeyID.String == "",
		TemplateID:              rec.TemplateID.String,
		IssuerID:                rec.IssuerID.String,
		IssuerSerialNumber:      rec.IssuerSerialNumber.String,
		Organization:            rec.Organization.String,
		OrganizationalUnit:      rec.OrganizationalUnit.String,
		Locality:                rec.Locality.String,
		Province:                rec.Province.String,
		Country:                 rec.Country.String,
		KeyAlgorithm:            rec.KeyAlgorithm.String,
		KeySize:                 intPtrFromNullInt64(rec.KeySize),
		Curve:                   rec.Curve.String,
		SignatureAlgorithm:      rec.SignatureAlgorithm.String,
		IsCA:                    rec.IsCa == 1,
		PathLength:              intPtrFromNullInt64(rec.PathLength),
		KeyUsage:                splitCSV(rec.KeyUsage.String),
		ExtendedKeyUsage:        splitCSV(rec.ExtendedKeyUsage.String),
		RenewedFromID:           rec.RenewedFromID.String,
		SupersededByID:          rec.SupersededByID.String,
		SKID:                    rec.Skid,
		AKID:                    rec.Akid,
		NotBefore:               rec.NotBefore,
		NotAfter:                rec.NotAfter,
		IsRevoked:               rec.IsRevoked.Valid && rec.IsRevoked.Int64 == 1,
		RevocationReason:        intPtrFromNullInt64(rec.RevocationReason),
		RevocationTime:          timePtrFromNullTime(rec.RevocationTime),
		InvalidityDate:          timePtrFromNullTime(rec.InvalidityDate),
		CRLDistributionPoints:   crlDistributionPoints,
		OCSPURLs:                ocspURLs,
		CAIssuerURLs:            caIssuerURLs,
		PermittedDNSDomains:     permittedDNS,
		ExcludedDNSDomains:      excludedDNS,
		PermittedIPRanges:       permittedIP,
		ExcludedIPRanges:        excludedIP,
		PermittedEmailAddresses: permittedEmail,
		ExcludedEmailAddresses:  excludedEmail,
		PermittedURIDomains:     permittedURI,
		ExcludedURIDomains:      excludedURI,
		PolicyOIDs:              policyOIDs,
		InhibitAnyPolicy:        inhibitAnyPolicy,
		SANs:                    sanDTOs(sans),
		CreatedAt:               rec.CreatedAt,
	}, nil
}

func (s *Service) csrDetailFromRecord(ctx context.Context, rec sqlc.Csr) (CSRDetail, error) {
	sans, err := s.q.ListCSRSANs(ctx, rec.ID)
	if err != nil {
		return CSRDetail{}, dbError("CSR SANs", err)
	}
	return CSRDetail{
		ID:                   rec.ID,
		CommonName:           rec.CommonName,
		KeyID:                rec.KeyID.String,
		Organization:         rec.Organization.String,
		OrganizationalUnit:   rec.OrganizationalUnit.String,
		Locality:             rec.Locality.String,
		Province:             rec.Province.String,
		Country:              rec.Country.String,
		KeyAlgorithm:         rec.KeyAlgorithm.String,
		PublicKeyFingerprint: rec.PublicKeyFingerprint.String,
		Status:               rec.Status,
		IsExternal:           !rec.KeyID.Valid || rec.KeyID.String == "",
		CertificateID:        rec.CertificateID.String,
		ReviewedAt:           timePtrFromNullTime(rec.ReviewedAt),
		ReviewReason:         rec.ReviewReason.String,
		SANs:                 csrSanDTOs(sans),
		CreatedAt:            rec.CreatedAt,
	}, nil
}

func crlSummaryFromRecord(rec sqlc.Crl, entryCount int) CRLSummary {
	return CRLSummary{
		ID:         rec.ID,
		Name:       rec.Name,
		CRLNumber:  rec.CrlNumber,
		IssuerID:   rec.IssuerID,
		ThisUpdate: rec.ThisUpdate,
		NextUpdate: rec.NextUpdate,
		EntryCount: entryCount,
		CreatedAt:  rec.CreatedAt,
	}
}

func crlEntryDTOs(rows []sqlc.CrlEntry) []CRLEntryDetail {
	out := make([]CRLEntryDetail, 0, len(rows))
	for _, row := range rows {
		var reason *int
		if row.RevocationReason.Valid {
			v := int(row.RevocationReason.Int64)
			reason = &v
		}
		out = append(out, CRLEntryDetail{
			CertificateID:    row.CertificateID.String,
			SerialNumber:     row.SerialNumber,
			RevocationReason: reason,
			RevocationTime:   timePtrFromNullTime(row.RevocationTime),
			InvalidityDate:   timePtrFromNullTime(row.InvalidityDate),
		})
	}
	return out
}

func (s *Service) certificateTemplateDetailFromRecord(ctx context.Context, rec sqlc.CertificateTemplate) (CertificateTemplateDetail, error) {
	sans, err := s.q.ListCertificateTemplateSANs(ctx, rec.ID)
	if err != nil {
		return CertificateTemplateDetail{}, dbError("certificate template SANs", err)
	}
	sanList := make([]SAN, 0, len(sans))
	for _, san := range sans {
		sanList = append(sanList, SAN{Kind: san.Kind, Value: san.Value})
	}
	return CertificateTemplateDetail{
		ID:                      rec.ID,
		Name:                    rec.Name,
		Description:             rec.Description.String,
		CertType:                rec.CertType,
		KeyAlgorithm:            rec.KeyAlgorithm,
		KeyUsage:                rec.KeyUsage.String,
		ExtendedKeyUsage:        rec.ExtendedKeyUsage.String,
		ValidityHours:           rec.ValidityHours,
		PathLength:              intPtrFromNullInt64(rec.PathLength),
		IsCA:                    rec.IsCa == 1,
		CommonName:              rec.CommonName.String,
		Organization:            rec.Organization.String,
		OrganizationalUnit:      rec.OrganizationalUnit.String,
		Locality:                rec.Locality.String,
		Province:                rec.Province.String,
		Country:                 rec.Country.String,
		CRLDistributionPoints:   rec.CrlDistributionPoints.String,
		OCSPURLs:                rec.OcspUrls.String,
		CAIssuerURLs:            rec.CaIssuerUrls.String,
		PermittedDNSDomains:     rec.PermittedDnsDomains.String,
		ExcludedDNSDomains:      rec.ExcludedDnsDomains.String,
		PermittedIPRanges:       rec.PermittedIpRanges.String,
		ExcludedIPRanges:        rec.ExcludedIpRanges.String,
		PermittedEmailAddresses: rec.PermittedEmailAddresses.String,
		ExcludedEmailAddresses:  rec.ExcludedEmailAddresses.String,
		PermittedURIDomains:     rec.PermittedUriDomains.String,
		ExcludedURIDomains:      rec.ExcludedUriDomains.String,
		PolicyOIDs:              rec.PolicyOids.String,
		InhibitAnyPolicy:        intPtrFromNullInt64(rec.InhibitAnyPolicy),
		SANs:                    sanList,
		CreatedAt:               rec.CreatedAt,
		UpdatedAt:               rec.UpdatedAt,
	}, nil
}

func settingDetailFromRecord(rec sqlc.Setting) SettingDetail {
	detail := SettingDetail{
		Key:       rec.Key,
		Value:     rec.Value,
		UpdatedAt: rec.UpdatedAt,
	}
	if def, ok := settingDefinitions[rec.Key]; ok {
		detail.Type = def.Type
		detail.Description = def.Description
		detail.IsDefault = rec.Value == def.Default
	}
	return detail
}

func auditDetailFromRecord(rec sqlc.AuditEvent) AuditEventDetail {
	detail := AuditEventDetail{
		ID:         rec.ID,
		OccurredAt: rec.OccurredAt,
		EventType:  rec.EventType,
		EntityType: rec.EntityType.String,
		EntityID:   rec.EntityID.String,
		Actor:      rec.Actor.String,
		Source:     rec.Source.String,
		PrevHash:   rec.PrevHash.String,
		EventHash:  rec.EventHash.String,
	}
	if rec.Details.Valid && rec.Details.String != "" {
		var decoded map[string]any
		if err := json.Unmarshal([]byte(rec.Details.String), &decoded); err == nil {
			detail.Details = decoded
		} else {
			detail.DetailsRaw = rec.Details.String
		}
	}
	return detail
}

// GenerateKeyDetail creates a key pair and returns a GUI-safe detail DTO.
func (s *Service) GenerateKeyDetail(ctx context.Context, req GenerateKeyRequest) (KeyDetail, error) {
	created, err := s.GenerateKey(ctx, req)
	if err != nil {
		return KeyDetail{}, err
	}
	return keyDetailFromRecord(created), nil
}

// ImportKeyDetail imports a key and returns a GUI-safe detail DTO.
func (s *Service) ImportKeyDetail(ctx context.Context, req ImportKeyRequest) (KeyDetail, error) {
	created, err := s.ImportKey(ctx, req)
	if err != nil {
		return KeyDetail{}, err
	}
	return keyDetailFromRecord(created), nil
}

// GetKeyDetail returns a GUI-safe key detail without private-key material.
func (s *Service) GetKeyDetail(ctx context.Context, id string) (KeyDetail, error) {
	rec, err := s.GetKey(ctx, id)
	if err != nil {
		return KeyDetail{}, err
	}
	return keyDetailFromRecord(rec), nil
}

// IssueCertificateDetail issues a certificate and returns a GUI-safe detail DTO.
func (s *Service) IssueCertificateDetail(ctx context.Context, req IssueRequest) (CertificateDetail, error) {
	created, err := s.IssueCertificate(ctx, req)
	if err != nil {
		return CertificateDetail{}, err
	}
	return s.GetCertificateDetail(ctx, created.ID)
}

// GetCertificateDetail returns a GUI-safe certificate detail including SANs
// and without the PEM payload.
func (s *Service) GetCertificateDetail(ctx context.Context, id string) (CertificateDetail, error) {
	rec, err := s.GetCertificate(ctx, id)
	if err != nil {
		return CertificateDetail{}, err
	}
	return s.certificateDetailFromRecord(ctx, rec)
}

// ImportCertificateDetail imports a certificate and returns a GUI-safe detail DTO.
func (s *Service) ImportCertificateDetail(ctx context.Context, req ImportCertificateRequest) (CertificateDetail, error) {
	created, err := s.ImportCertificate(ctx, req)
	if err != nil {
		return CertificateDetail{}, err
	}
	return s.GetCertificateDetail(ctx, created.ID)
}

// RotateCertificateDetail rotates a certificate and returns a GUI-safe detail DTO.
func (s *Service) RotateCertificateDetail(ctx context.Context, req RotateRequest) (CertificateDetail, error) {
	created, err := s.RotateCertificate(ctx, req)
	if err != nil {
		return CertificateDetail{}, err
	}
	return s.GetCertificateDetail(ctx, created.ID)
}

// GenerateCSRDetail creates a CSR and returns a GUI-safe detail DTO.
func (s *Service) GenerateCSRDetail(ctx context.Context, req GenerateCSRRequest) (CSRDetail, error) {
	created, err := s.GenerateCSR(ctx, req)
	if err != nil {
		return CSRDetail{}, err
	}
	return s.csrDetailFromRecord(ctx, created)
}

// ImportCSRDetail imports an external CSR and returns a GUI-safe detail DTO.
func (s *Service) ImportCSRDetail(ctx context.Context, csrPEM string) (CSRDetail, error) {
	created, err := s.ImportCSR(ctx, csrPEM)
	if err != nil {
		return CSRDetail{}, err
	}
	return s.csrDetailFromRecord(ctx, created)
}

// GetCSRDetail returns a GUI-safe CSR detail including SANs and review data,
// without the CSR PEM payload.
func (s *Service) GetCSRDetail(ctx context.Context, id string) (CSRDetail, error) {
	rec, err := s.GetCSR(ctx, id)
	if err != nil {
		return CSRDetail{}, err
	}
	return s.csrDetailFromRecord(ctx, rec)
}

// SignCSRDetail signs a pending CSR and returns the issued certificate as a
// GUI-safe detail DTO.
func (s *Service) SignCSRDetail(ctx context.Context, req SignCSRRequest) (CertificateDetail, error) {
	created, err := s.SignCSR(ctx, req)
	if err != nil {
		return CertificateDetail{}, err
	}
	return s.GetCertificateDetail(ctx, created.ID)
}

// GenerateCRLDetail generates a CRL and returns a GUI-safe detail DTO.
func (s *Service) GenerateCRLDetail(ctx context.Context, req GenerateCRLRequest) (CRLDetail, error) {
	created, err := s.GenerateCRL(ctx, req)
	if err != nil {
		return CRLDetail{}, err
	}
	return s.GetCRLDetail(ctx, created.ID)
}

// ImportCRLDetail imports a CRL and returns a GUI-safe detail DTO.
func (s *Service) ImportCRLDetail(ctx context.Context, req ImportCRLRequest) (CRLDetail, error) {
	created, err := s.ImportCRL(ctx, req)
	if err != nil {
		return CRLDetail{}, err
	}
	return s.GetCRLDetail(ctx, created.ID)
}

// GetCRLDetail returns a GUI-safe CRL detail including entries, without the
// CRL PEM payload.
func (s *Service) GetCRLDetail(ctx context.Context, id string) (CRLDetail, error) {
	rec, err := s.GetCRL(ctx, id)
	if err != nil {
		return CRLDetail{}, err
	}
	entries, err := s.q.ListCRLEntries(ctx, id)
	if err != nil {
		return CRLDetail{}, dbError("CRL entries", err)
	}
	return CRLDetail{
		CRLSummary: crlSummaryFromRecord(rec, len(entries)),
		Entries:    crlEntryDTOs(entries),
	}, nil
}

// ListCRLSummaries returns GUI-safe CRL summaries without PEM payloads,
// honoring all filters and pagination fields on ListCRLsRequest.
func (s *Service) ListCRLSummaries(ctx context.Context, req ListCRLsRequest) ([]CRLSummary, error) {
	page, err := s.QueryCRLs(ctx, req)
	if err != nil {
		return nil, err
	}
	return page.Items, nil
}

// CreateCertificateTemplateDetail creates a template and returns a GUI-safe DTO.
func (s *Service) CreateCertificateTemplateDetail(ctx context.Context, req CertificateTemplateRequest) (CertificateTemplateDetail, error) {
	created, err := s.CreateCertificateTemplate(ctx, req)
	if err != nil {
		return CertificateTemplateDetail{}, err
	}
	return s.certificateTemplateDetailFromRecord(ctx, created)
}

// UpdateCertificateTemplateDetail updates a template and returns a GUI-safe DTO.
func (s *Service) UpdateCertificateTemplateDetail(ctx context.Context, id string, req CertificateTemplateRequest) (CertificateTemplateDetail, error) {
	updated, err := s.UpdateCertificateTemplate(ctx, id, req)
	if err != nil {
		return CertificateTemplateDetail{}, err
	}
	return s.certificateTemplateDetailFromRecord(ctx, updated)
}

// GetCertificateTemplateDetail returns a GUI-safe template detail DTO.
func (s *Service) GetCertificateTemplateDetail(ctx context.Context, id string) (CertificateTemplateDetail, error) {
	tpl, err := s.GetCertificateTemplate(ctx, id)
	if err != nil {
		return CertificateTemplateDetail{}, err
	}
	return s.certificateTemplateDetailFromRecord(ctx, tpl)
}

// ListCertificateTemplateDetails returns GUI-safe template detail DTOs.
func (s *Service) ListCertificateTemplateDetails(ctx context.Context) ([]CertificateTemplateDetail, error) {
	templates, err := s.ListCertificateTemplates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]CertificateTemplateDetail, 0, len(templates))
	for _, tpl := range templates {
		detail, err := s.certificateTemplateDetailFromRecord(ctx, tpl)
		if err != nil {
			return nil, err
		}
		out = append(out, detail)
	}
	return out, nil
}

// GetSettingDetail returns a GUI-safe setting detail with typed metadata.
func (s *Service) GetSettingDetail(ctx context.Context, key string) (SettingDetail, error) {
	value, err := s.GetSetting(ctx, key)
	if err != nil {
		return SettingDetail{}, err
	}
	rec := sqlc.Setting{Key: key, Value: value}
	if stored, err := s.q.GetSetting(ctx, key); err == nil {
		rec = stored
	} else if !errors.Is(err, sql.ErrNoRows) {
		return SettingDetail{}, dbError("setting", err)
	}
	return settingDetailFromRecord(rec), nil
}

// SetSettingDetail stores a setting and returns a GUI-safe detail DTO.
func (s *Service) SetSettingDetail(ctx context.Context, key, value string) (SettingDetail, error) {
	rec, err := s.SetSetting(ctx, key, value)
	if err != nil {
		return SettingDetail{}, err
	}
	return settingDetailFromRecord(rec), nil
}

// ListSettingDetails returns GUI-safe setting details ordered by key.
func (s *Service) ListSettingDetails(ctx context.Context) ([]SettingDetail, error) {
	settings, err := s.ListSettings(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]SettingDetail, 0, len(settings))
	for _, rec := range settings {
		out = append(out, settingDetailFromRecord(rec))
	}
	return out, nil
}

// ListAuditEventDetails returns GUI-safe audit events with decoded details.
func (s *Service) ListAuditEventDetails(ctx context.Context, limit, offset int) ([]AuditEventDetail, error) {
	events, err := s.ListAuditEvents(ctx, limit, offset)
	if err != nil {
		return nil, err
	}
	out := make([]AuditEventDetail, 0, len(events))
	for _, rec := range events {
		out = append(out, auditDetailFromRecord(rec))
	}
	return out, nil
}
