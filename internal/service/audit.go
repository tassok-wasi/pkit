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
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/logger"
	"github.com/tassok-wasi/pkit/internal/pki"
	store "github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/internal/util"
)

// Audit event catalog:
//   - KEY_CREATED {name, algorithm}, KEY_RENAMED {name}, KEY_DELETED {},
//     KEY_STATUS_CHANGED {old_status, new_status}
//   - CERTIFICATE_ISSUED {common_name, type, serial, template_id?}, CERTIFICATE_REVOKED {reason},
//     CERTIFICATE_ROTATED {previous_id}, CERTIFICATE_DELETED {serial}
//   - CSR_CREATED {common_name}, CSR_IMPORTED {common_name}, CSR_SIGNED {certificate_id, template_id?},
//     CSR_REJECTED {reason}
//   - CRL_GENERATED {issuer_id, crl_number, entries},
//     CRL_AUTO_GENERATE_FAILED {issuer_id, error}
//   - TEMPLATE_CREATED {name}, TEMPLATE_UPDATED {name}, TEMPLATE_DELETED {}
//   - SETTING_UPDATED {key}, SETTING_DELETED {key}
//   - KEYSTORE_INITIALIZED {}, KEYSTORE_UNLOCKED {}, KEYSTORE_PASSWORD_CHANGED {},
//     KEYSTORE_BACKED_UP {path}, KEYSTORE_BACKUP_DELETED {path},
//     KEYSTORE_BACKUPS_DELETED {requested, all?, deleted?, count?},
//     KEYSTORE_INTEGRITY_CHECKED {ok}, KEYSTORE_RESTORED {backup, safety_backup}
//   - <ENTITY>_EXPORTED {format}
//   - AUDIT_EVENTS_PRUNED {deleted, keep_days?, keep_latest?}
// Audit writes are best-effort and happen after successful mutations; failures
// are logged without hiding the primary operation result.

// audit writes an audit event. Audit failures are logged but do not fail the
// primary operation; the event table is best-effort operational history.
func (s *Service) audit(ctx context.Context, eventType AuditEventType, entityType AuditEntityType, entityID string, details map[string]any) {
	s.auditWithSource(ctx, "", eventType, entityType, entityID, details)
}

func (s *Service) auditWithSource(ctx context.Context, sourceOverride AuditSource, eventType AuditEventType, entityType AuditEntityType, entityID string, details map[string]any) {
	source := sourceOverride
	if source == "" {
		source = s.auditSource
	}
	if source == "" {
		source = AuditSourceSystem
	}
	params := sqlc.CreateAuditEventParams{
		EventType:  string(eventType),
		EntityType: nullString(string(entityType)),
		EntityID:   nullString(entityID),
		Actor:      nullString(s.auditActor),
		Source:     nullString(string(source)),
	}
	if len(details) > 0 {
		payload, err := json.Marshal(details)
		if err != nil {
			logger.Warn("failed to encode audit details", "event_type", eventType, "error", err)
		} else {
			params.Details = sql.NullString{String: string(payload), Valid: true}
		}
	}
	prevHash := ""
	latest, err := s.q.GetLatestAuditEventHash(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		logger.Warn("failed to read latest audit event hash", "event_type", eventType, "error", err)
	} else if err == nil && latest.Valid {
		prevHash = latest.String
	}
	params.PrevHash = nullString(prevHash)
	params.EventHash = sql.NullString{
		String: computeAuditHash(prevHash, string(eventType), params.EntityType.String, params.EntityID.String, params.Actor.String, params.Source.String, params.Details.String),
		Valid:  true,
	}
	if _, err := s.q.CreateAuditEvent(ctx, params); err != nil {
		logger.Warn("failed to write audit event", "event_type", eventType, "entity_id", entityID, "error", err)
	}
}

// RecordExport writes an export audit event after an adapter successfully
// writes the artifact to its destination.
func (s *Service) RecordExport(ctx context.Context, entityType AuditEntityType, entityID, format string) {
	eventType, ok := auditExportEventTypes[entityType]
	if !ok {
		logger.Warn("unknown audit export entity type", "entity_type", entityType)
		return
	}
	s.audit(ctx, eventType, entityType, entityID, map[string]any{"format": format})
}

// ListAuditEvents returns newest events first with optional pagination.
func (s *Service) ListAuditEvents(ctx context.Context, limit, offset int) ([]sqlc.AuditEvent, error) {
	if limit == 0 && offset == 0 {
		events, err := s.q.ListAllAuditEvents(ctx)
		if err != nil {
			return nil, dbError("audit events", err)
		}
		return events, nil
	}
	events, err := s.q.ListAuditEvents(ctx, sqlc.ListAuditEventsParams{
		Limit:  int64(limit),
		Offset: int64(offset),
	})
	if err != nil {
		return nil, dbError("audit events", err)
	}
	return events, nil
}

// AuditEventFilter filters and paginates audit events. Zero-value fields are
// treated as unset filters.
type AuditEventFilter struct {
	EventType  string    `json:"event_type"`
	EntityType string    `json:"entity_type"`
	EntityID   string    `json:"entity_id"`
	Actor      string    `json:"actor"`
	Source     string    `json:"source"`
	From       time.Time `json:"from"`
	To         time.Time `json:"to"`
	Limit      int       `json:"limit"`
	Offset     int       `json:"offset"`
}

// AuditEventPage is a paginated GUI-safe audit event result.
type AuditEventPage struct {
	Items  []AuditEventDetail `json:"items"`
	Total  int64              `json:"total"`
	Limit  int                `json:"limit"`
	Offset int                `json:"offset"`
}

// AuditRetentionRequest describes explicit audit retention cleanup. Neither
// limit is applied automatically; callers must invoke PruneAuditEvents.
type AuditRetentionRequest struct {
	KeepDays   int `json:"keep_days"`
	KeepLatest int `json:"keep_latest"`
}

// QueryAuditEvents returns filtered audit events newest-first with total count
// and decoded details.
func (s *Service) QueryAuditEvents(ctx context.Context, filter AuditEventFilter) (AuditEventPage, error) {
	if filter.Limit < 0 || filter.Offset < 0 {
		return AuditEventPage{}, pkgerr.Validation("audit limit and offset must not be negative")
	}
	if !filter.From.IsZero() && !filter.To.IsZero() && filter.From.After(filter.To) {
		return AuditEventPage{}, pkgerr.Validation("audit from time must not be after to time")
	}
	countParams := sqlc.CountAuditEventsFilteredParams{
		EventType:  nullString(filter.EventType),
		EntityType: nullString(filter.EntityType),
		EntityID:   nullString(filter.EntityID),
		Actor:      nullString(filter.Actor),
		Source:     nullString(filter.Source),
		FromTime:   nullableTime(filter.From),
		ToTime:     nullableTime(filter.To),
	}
	total, err := s.q.CountAuditEventsFiltered(ctx, countParams)
	if err != nil {
		return AuditEventPage{}, dbError("audit events", err)
	}
	limit := int64(filter.Limit)
	if filter.Limit == 0 {
		limit = -1
	}
	listParams := sqlc.ListAuditEventsFilteredParams{
		EventType:  countParams.EventType,
		EntityType: countParams.EntityType,
		EntityID:   countParams.EntityID,
		Actor:      countParams.Actor,
		Source:     countParams.Source,
		FromTime:   countParams.FromTime,
		ToTime:     countParams.ToTime,
		Limit:      limit,
		Offset:     int64(filter.Offset),
	}
	events, err := s.q.ListAuditEventsFiltered(ctx, listParams)
	if err != nil {
		return AuditEventPage{}, dbError("audit events", err)
	}
	items := make([]AuditEventDetail, 0, len(events))
	for _, rec := range events {
		items = append(items, auditDetailFromRecord(rec))
	}
	return AuditEventPage{
		Items:  items,
		Total:  total,
		Limit:  filter.Limit,
		Offset: filter.Offset,
	}, nil
}

func nullableTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC()
}

// PruneAuditEvents explicitly deletes audit events matching the retention
// request and returns the number deleted. It is never called automatically.
func (s *Service) PruneAuditEvents(ctx context.Context, req AuditRetentionRequest) (int64, error) {
	if req.KeepDays < 0 || req.KeepLatest < 0 {
		return 0, pkgerr.Validation("audit retention values must not be negative")
	}
	if req.KeepDays == 0 && req.KeepLatest == 0 {
		return 0, pkgerr.Validation("audit retention requires KeepDays or KeepLatest")
	}
	var deleted int64
	if req.KeepDays > 0 {
		cutoff := time.Now().UTC().AddDate(0, 0, -req.KeepDays)
		n, err := s.q.DeleteAuditEventsOlderThan(ctx, cutoff)
		if err != nil {
			return 0, dbError("audit events", err)
		}
		deleted += n
	}
	if req.KeepLatest > 0 {
		n, err := s.q.DeleteAuditEventsKeepLatest(ctx, int64(req.KeepLatest))
		if err != nil {
			return 0, dbError("audit events", err)
		}
		deleted += n
	}
	details := map[string]any{"deleted": deleted}
	if req.KeepDays > 0 {
		details["keep_days"] = req.KeepDays
	}
	if req.KeepLatest > 0 {
		details["keep_latest"] = req.KeepLatest
	}
	if deleted > 0 {
		if err := s.reanchorAuditChain(ctx); err != nil {
			logger.Warn("failed to re-anchor audit chain after prune", "error", err)
		}
	}
	s.audit(ctx, AuditEventAuditEventsPruned, AuditEntityAudit, "", details)
	return deleted, nil
}

// ListCertificateSANs returns stored SAN rows for a certificate.
func (s *Service) ListCertificateSANs(ctx context.Context, certificateID string) ([]sqlc.CertificateSan, error) {
	if _, err := s.getCertificateRecord(ctx, certificateID); err != nil {
		return nil, dbError("certificate", err)
	}
	sans, err := s.q.ListCertificateSANs(ctx, certificateID)
	if err != nil {
		return nil, dbError("certificate SANs", err)
	}
	return sans, nil
}

// ListCSRSANs returns stored SAN rows for a CSR.
func (s *Service) ListCSRSANs(ctx context.Context, csrID string) ([]sqlc.CsrSan, error) {
	if _, err := s.q.GetCSRByID(ctx, csrID); err != nil {
		return nil, dbError("CSR", err)
	}
	sans, err := s.q.ListCSRSANs(ctx, csrID)
	if err != nil {
		return nil, dbError("CSR SANs", err)
	}
	return sans, nil
}

// ListCRLEntries returns the immutable revoked-entry snapshot for a CRL.
func (s *Service) ListCRLEntries(ctx context.Context, crlID string) ([]sqlc.CrlEntry, error) {
	if _, err := s.q.GetCRLByID(ctx, crlID); err != nil {
		return nil, dbError("CRL", err)
	}
	entries, err := s.q.ListCRLEntries(ctx, crlID)
	if err != nil {
		return nil, dbError("CRL entries", err)
	}
	return entries, nil
}

// Certificate template operations.

// CertificateTemplateRequest is the editable template definition.
type CertificateTemplateRequest struct {
	Name                    string `json:"name"`
	Description             string `json:"description"`
	CertType                string `json:"cert_type"`
	KeyAlgorithm            string `json:"key_algorithm"`
	KeyUsage                string `json:"key_usage"`
	ExtendedKeyUsage        string `json:"extended_key_usage"`
	ValidityHours           int64  `json:"validity_hours"`
	PathLength              *int   `json:"path_length"`
	IsCA                    bool   `json:"is_ca"`
	CommonName              string `json:"common_name"`
	Organization            string `json:"organization"`
	OrganizationalUnit      string `json:"organizational_unit"`
	Locality                string `json:"locality"`
	Province                string `json:"province"`
	Country                 string `json:"country"`
	CRLDistributionPoints   string `json:"crl_distribution_points"`
	OCSPURLs                string `json:"ocsp_urls"`
	CAIssuerURLs            string `json:"ca_issuer_urls"`
	PermittedDNSDomains     string `json:"permitted_dns_domains"`
	ExcludedDNSDomains      string `json:"excluded_dns_domains"`
	PermittedIPRanges       string `json:"permitted_ip_ranges"`
	ExcludedIPRanges        string `json:"excluded_ip_ranges"`
	PermittedEmailAddresses string `json:"permitted_email_addresses"`
	ExcludedEmailAddresses  string `json:"excluded_email_addresses"`
	PermittedURIDomains     string `json:"permitted_uri_domains"`
	ExcludedURIDomains      string `json:"excluded_uri_domains"`
	PolicyOIDs              string `json:"policy_oids"`
	InhibitAnyPolicy        *int   `json:"inhibit_any_policy,omitempty"`
	SANs                    []SAN  `json:"sans"`
}

func (r CertificateTemplateRequest) validate() error {
	if r.Name == "" {
		return pkgerr.Validation("template name cannot be empty")
	}
	switch r.CertType {
	case "CA", "INTERMEDIATE", "LEAF":
	default:
		return pkgerr.Validation("unsupported certificate type %q", r.CertType)
	}
	if r.ValidityHours <= 0 {
		return pkgerr.Validation("validity hours must be greater than zero")
	}
	if r.PathLength != nil && *r.PathLength < 0 {
		return pkgerr.Validation("path length must not be negative")
	}
	if _, err := normalizeURLList("CRL distribution point", r.CRLDistributionPoints); err != nil {
		return err
	}
	if _, err := normalizeURLList("OCSP", r.OCSPURLs); err != nil {
		return err
	}
	if _, err := normalizeURLList("CA issuer", r.CAIssuerURLs); err != nil {
		return err
	}
	if err := pki.ValidateNameConstraints(&pki.NameConstraints{
		PermittedDNSDomains:     util.SplitCSV(r.PermittedDNSDomains),
		ExcludedDNSDomains:      util.SplitCSV(r.ExcludedDNSDomains),
		PermittedIPRanges:       util.SplitCSV(r.PermittedIPRanges),
		ExcludedIPRanges:        util.SplitCSV(r.ExcludedIPRanges),
		PermittedEmailAddresses: util.SplitCSV(r.PermittedEmailAddresses),
		ExcludedEmailAddresses:  util.SplitCSV(r.ExcludedEmailAddresses),
		PermittedURIDomains:     util.SplitCSV(r.PermittedURIDomains),
		ExcludedURIDomains:      util.SplitCSV(r.ExcludedURIDomains),
	}); err != nil {
		return pkgerr.Validation("invalid name constraints: %v", err)
	}
	if r.CertType == "LEAF" && (strings.TrimSpace(r.PermittedDNSDomains) != "" || strings.TrimSpace(r.ExcludedDNSDomains) != "" ||
		strings.TrimSpace(r.PermittedIPRanges) != "" || strings.TrimSpace(r.ExcludedIPRanges) != "" ||
		strings.TrimSpace(r.PermittedEmailAddresses) != "" || strings.TrimSpace(r.ExcludedEmailAddresses) != "" ||
		strings.TrimSpace(r.PermittedURIDomains) != "" || strings.TrimSpace(r.ExcludedURIDomains) != "") {
		return pkgerr.Validation("name constraints are only valid on CA templates")
	}
	if r.InhibitAnyPolicy != nil {
		if *r.InhibitAnyPolicy < 0 {
			return pkgerr.Validation("inhibit any policy must not be negative")
		}
		if r.CertType == "LEAF" {
			return pkgerr.Validation("inhibit any policy is only valid on CA templates")
		}
	}
	if _, err := pki.ValidatePolicyOIDs(util.SplitCSV(r.PolicyOIDs)); err != nil {
		return pkgerr.Validation("invalid policy OID: %v", err)
	}
	for _, san := range r.SANs {
		kind := strings.ToUpper(strings.TrimSpace(san.Kind))
		switch kind {
		case "DNS", "IP", "EMAIL", "URI":
		default:
			return pkgerr.Validation("unsupported SAN kind %q", san.Kind)
		}
		if strings.TrimSpace(san.Value) == "" {
			return pkgerr.Validation("SAN value cannot be empty")
		}
	}
	return nil
}

// normalizeURLList validates a comma-separated or repeated URL list and
// returns the canonical comma-separated representation.
func normalizeURLList(field, raw string) (string, error) {
	values := strings.Split(raw, ",")
	clean, err := pki.ValidateURLs(field, values)
	if err != nil {
		return "", pkgerr.Validation("%v", err)
	}
	return strings.Join(clean, ","), nil
}

func normalizeTemplateSANs(sans []SAN) []SAN {
	seen := make(map[string]bool, len(sans))
	out := make([]SAN, 0, len(sans))
	for _, san := range sans {
		kind := strings.ToUpper(strings.TrimSpace(san.Kind))
		value := strings.TrimSpace(san.Value)
		if kind == "" || value == "" {
			continue
		}
		key := kind + "\x00" + value
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, SAN{Kind: kind, Value: value})
	}
	return out
}

func (r CertificateTemplateRequest) params() (name string, description sql.NullString, certType string, keyAlgorithm string, keyUsage, extKeyUsage sql.NullString, validityHours int64, pathLength sql.NullInt64, isCA int64) {
	keyAlgorithm = r.KeyAlgorithm
	if keyAlgorithm == "" {
		keyAlgorithm = "ed25519"
	}
	isCA = 0
	if r.CertType == "CA" || r.CertType == "INTERMEDIATE" {
		isCA = 1
	}
	if r.PathLength != nil {
		pathLength = sql.NullInt64{Int64: int64(*r.PathLength), Valid: true}
	}
	return r.Name, nullString(r.Description), r.CertType, keyAlgorithm, nullString(r.KeyUsage), nullString(r.ExtendedKeyUsage), r.ValidityHours, pathLength, isCA
}

func (s *Service) CreateCertificateTemplate(ctx context.Context, req CertificateTemplateRequest) (sqlc.CertificateTemplate, error) {
	if err := req.validate(); err != nil {
		return sqlc.CertificateTemplate{}, err
	}
	name, description, certType, keyAlgorithm, keyUsage, extKeyUsage, validityHours, pathLength, isCA := req.params()
	commonName := nullString(strings.TrimSpace(req.CommonName))
	organization := nullString(strings.TrimSpace(req.Organization))
	organizationalUnit := nullString(strings.TrimSpace(req.OrganizationalUnit))
	locality := nullString(strings.TrimSpace(req.Locality))
	province := nullString(strings.TrimSpace(req.Province))
	country := nullString(strings.TrimSpace(req.Country))
	sans := normalizeTemplateSANs(req.SANs)
	crlDP, _ := normalizeURLList("CRL distribution point", req.CRLDistributionPoints)
	ocspURLs, _ := normalizeURLList("OCSP", req.OCSPURLs)
	caIssuerURLs, _ := normalizeURLList("CA issuer", req.CAIssuerURLs)
	normalizedCSV := func(raw string) string {
		return strings.Join(util.SplitCSV(raw), ",")
	}
	var inhibitAnyPolicy sql.NullInt64
	if req.InhibitAnyPolicy != nil {
		inhibitAnyPolicy = sql.NullInt64{Int64: int64(*req.InhibitAnyPolicy), Valid: true}
	}

	var created sqlc.CertificateTemplate
	err := store.RunInTx(ctx, s.db, func(txQuerier sqlc.Querier) error {
		var txErr error
		created, txErr = createWithIDRetry("certificate_templates", func() (sqlc.CertificateTemplate, error) {
			return txQuerier.CreateCertificateTemplate(ctx, sqlc.CreateCertificateTemplateParams{
				Name:                    name,
				Description:             description,
				CertType:                certType,
				KeyAlgorithm:            keyAlgorithm,
				KeyUsage:                keyUsage,
				ExtendedKeyUsage:        extKeyUsage,
				ValidityHours:           validityHours,
				PathLength:              pathLength,
				IsCa:                    isCA,
				CommonName:              commonName,
				Organization:            organization,
				OrganizationalUnit:      organizationalUnit,
				Locality:                locality,
				Province:                province,
				Country:                 country,
				CrlDistributionPoints:   nullString(crlDP),
				OcspUrls:                nullString(ocspURLs),
				CaIssuerUrls:            nullString(caIssuerURLs),
				PermittedDnsDomains:     nullString(normalizedCSV(req.PermittedDNSDomains)),
				ExcludedDnsDomains:      nullString(normalizedCSV(req.ExcludedDNSDomains)),
				PermittedIpRanges:       nullString(normalizedCSV(req.PermittedIPRanges)),
				ExcludedIpRanges:        nullString(normalizedCSV(req.ExcludedIPRanges)),
				PermittedEmailAddresses: nullString(normalizedCSV(req.PermittedEmailAddresses)),
				ExcludedEmailAddresses:  nullString(normalizedCSV(req.ExcludedEmailAddresses)),
				PermittedUriDomains:     nullString(normalizedCSV(req.PermittedURIDomains)),
				ExcludedUriDomains:      nullString(normalizedCSV(req.ExcludedURIDomains)),
				PolicyOids:              nullString(normalizedCSV(req.PolicyOIDs)),
				InhibitAnyPolicy:        inhibitAnyPolicy,
			})
		})
		if txErr != nil {
			return txErr
		}
		for _, san := range sans {
			if txErr := txQuerier.CreateCertificateTemplateSAN(ctx, sqlc.CreateCertificateTemplateSANParams{
				TemplateID: created.ID,
				Kind:       san.Kind,
				Value:      san.Value,
			}); txErr != nil {
				return txErr
			}
		}
		return nil
	})
	if err != nil {
		return sqlc.CertificateTemplate{}, dbError("certificate template", err)
	}
	s.audit(ctx, AuditEventTemplateCreated, AuditEntityCertificateTemplate, created.ID, map[string]any{"name": created.Name})
	logger.Debug("certificate template created", "id", created.ID, "name", created.Name)
	return created, nil
}

func (s *Service) UpdateCertificateTemplate(ctx context.Context, id string, req CertificateTemplateRequest) (sqlc.CertificateTemplate, error) {
	if err := req.validate(); err != nil {
		return sqlc.CertificateTemplate{}, err
	}
	name, description, certType, keyAlgorithm, keyUsage, extKeyUsage, validityHours, pathLength, isCA := req.params()
	commonName := nullString(strings.TrimSpace(req.CommonName))
	organization := nullString(strings.TrimSpace(req.Organization))
	organizationalUnit := nullString(strings.TrimSpace(req.OrganizationalUnit))
	locality := nullString(strings.TrimSpace(req.Locality))
	province := nullString(strings.TrimSpace(req.Province))
	country := nullString(strings.TrimSpace(req.Country))
	sans := normalizeTemplateSANs(req.SANs)
	crlDP, _ := normalizeURLList("CRL distribution point", req.CRLDistributionPoints)
	ocspURLs, _ := normalizeURLList("OCSP", req.OCSPURLs)
	caIssuerURLs, _ := normalizeURLList("CA issuer", req.CAIssuerURLs)
	normalizedCSV := func(raw string) string {
		return strings.Join(util.SplitCSV(raw), ",")
	}
	var inhibitAnyPolicy sql.NullInt64
	if req.InhibitAnyPolicy != nil {
		inhibitAnyPolicy = sql.NullInt64{Int64: int64(*req.InhibitAnyPolicy), Valid: true}
	}

	var updated sqlc.CertificateTemplate
	err := store.RunInTx(ctx, s.db, func(txQuerier sqlc.Querier) error {
		var txErr error
		updated, txErr = txQuerier.UpdateCertificateTemplate(ctx, sqlc.UpdateCertificateTemplateParams{
			Name:                    name,
			Description:             description,
			CertType:                certType,
			KeyAlgorithm:            keyAlgorithm,
			KeyUsage:                keyUsage,
			ExtendedKeyUsage:        extKeyUsage,
			ValidityHours:           validityHours,
			PathLength:              pathLength,
			IsCa:                    isCA,
			CommonName:              commonName,
			Organization:            organization,
			OrganizationalUnit:      organizationalUnit,
			Locality:                locality,
			Province:                province,
			Country:                 country,
			CrlDistributionPoints:   nullString(crlDP),
			OcspUrls:                nullString(ocspURLs),
			CaIssuerUrls:            nullString(caIssuerURLs),
			PermittedDnsDomains:     nullString(normalizedCSV(req.PermittedDNSDomains)),
			ExcludedDnsDomains:      nullString(normalizedCSV(req.ExcludedDNSDomains)),
			PermittedIpRanges:       nullString(normalizedCSV(req.PermittedIPRanges)),
			ExcludedIpRanges:        nullString(normalizedCSV(req.ExcludedIPRanges)),
			PermittedEmailAddresses: nullString(normalizedCSV(req.PermittedEmailAddresses)),
			ExcludedEmailAddresses:  nullString(normalizedCSV(req.ExcludedEmailAddresses)),
			PermittedUriDomains:     nullString(normalizedCSV(req.PermittedURIDomains)),
			ExcludedUriDomains:      nullString(normalizedCSV(req.ExcludedURIDomains)),
			PolicyOids:              nullString(normalizedCSV(req.PolicyOIDs)),
			InhibitAnyPolicy:        inhibitAnyPolicy,
			ID:                      id,
		})
		if txErr != nil {
			return txErr
		}
		if txErr := txQuerier.DeleteCertificateTemplateSANs(ctx, id); txErr != nil {
			return txErr
		}
		for _, san := range sans {
			if txErr := txQuerier.CreateCertificateTemplateSAN(ctx, sqlc.CreateCertificateTemplateSANParams{
				TemplateID: id,
				Kind:       san.Kind,
				Value:      san.Value,
			}); txErr != nil {
				return txErr
			}
		}
		return nil
	})
	if err != nil {
		return sqlc.CertificateTemplate{}, dbError("certificate template", err)
	}
	s.audit(ctx, AuditEventTemplateUpdated, AuditEntityCertificateTemplate, id, map[string]any{"name": updated.Name})
	return updated, nil
}

func (s *Service) GetCertificateTemplate(ctx context.Context, id string) (sqlc.CertificateTemplate, error) {
	tpl, err := s.q.GetCertificateTemplateByID(ctx, id)
	if err != nil {
		return sqlc.CertificateTemplate{}, dbError("certificate template", err)
	}
	return tpl, nil
}

func (s *Service) ListCertificateTemplates(ctx context.Context) ([]sqlc.CertificateTemplate, error) {
	templates, err := s.q.ListCertificateTemplates(ctx)
	if err != nil {
		return nil, dbError("certificate templates", err)
	}
	return templates, nil
}

func (s *Service) DeleteCertificateTemplate(ctx context.Context, id string) error {
	if _, err := s.q.GetCertificateTemplateByID(ctx, id); err != nil {
		return dbError("certificate template", err)
	}
	if err := s.q.DeleteCertificateTemplateByID(ctx, id); err != nil {
		return dbError("certificate template", err)
	}
	s.audit(ctx, AuditEventTemplateDeleted, AuditEntityCertificateTemplate, id, nil)
	return nil
}

// BulkDeleteCertificateTemplates deletes each template independently.
func (s *Service) BulkDeleteCertificateTemplates(ctx context.Context, req BulkRequest) (BulkResult, error) {
	ids, err := normalizeBulkIDs(req.IDs)
	if err != nil {
		return BulkResult{}, err
	}
	return s.bulk(ids, "delete", func(id string) (string, string, error) {
		rec, getErr := s.q.GetCertificateTemplateByID(ctx, id)
		if getErr != nil {
			return "", "", dbError("certificate template", getErr)
		}
		return rec.Name, "", s.DeleteCertificateTemplate(ctx, id)
	}), nil
}
