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
	"sort"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
)

// RenewCertificateRequest describes a certificate renewal. By default a fresh
// key pair is generated; set KeepKey to reuse the certificate's stored key.
type RenewCertificateRequest struct {
	ID         string `json:"id"`
	IssuerID   string `json:"issuer_id"`
	KeyID      string `json:"key_id"`
	KeyType    string `json:"key_type"`
	KeepKey    bool   `json:"keep_key"`
	TTL        string `json:"ttl,omitempty"`
	TemplateID string `json:"template_id,omitempty"`
}

// RenewCertificate rotates a certificate while preserving its subject, SANs,
// key usages, path length, and validity duration.
func (s *Service) RenewCertificate(ctx context.Context, req RenewCertificateRequest) (CertificateDetail, error) {
	dbCert, err := s.getCertificateRecord(ctx, req.ID)
	if err != nil {
		return CertificateDetail{}, dbError("certificate", err)
	}
	if req.IssuerID == "" && dbCert.IssuerID.Valid {
		req.IssuerID = dbCert.IssuerID.String
	}
	if req.KeyID == "" && req.KeepKey {
		if !dbCert.KeyID.Valid || dbCert.KeyID.String == "" {
			return CertificateDetail{}, pkgerr.Validation("keyless certificate cannot be renewed with the same key; provide a key or generate a new one")
		}
		req.KeyID = dbCert.KeyID.String
	}
	templateID := req.TemplateID
	if templateID == "" && dbCert.TemplateID.Valid {
		templateID = dbCert.TemplateID.String
	}
	return s.RotateCertificateDetail(ctx, RotateRequest{
		ID:         req.ID,
		IssuerID:   req.IssuerID,
		KeyID:      req.KeyID,
		KeyType:    req.KeyType,
		TTL:        req.TTL,
		TemplateID: templateID,
	})
}

// ListExpiringCertificates returns non-revoked, unexpired certificates expiring
// within the requested duration, sorted by expiry ascending.
func (s *Service) ListExpiringCertificates(ctx context.Context, within time.Duration) ([]CertificateSummary, error) {
	if within <= 0 {
		return nil, pkgerr.Validation("expiry window must be greater than zero")
	}
	now := time.Now()
	deadline := now.Add(within)
	page, err := s.QueryCertificates(ctx, ListCertificatesRequest{ExpiresBefore: deadline})
	if err != nil {
		return nil, err
	}
	items := make([]CertificateSummary, 0)
	for _, cert := range page.Items {
		if cert.IsRevoked || cert.NotAfter.Before(now) {
			continue
		}
		items = append(items, cert)
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].NotAfter.Equal(items[j].NotAfter) {
			return items[i].ID < items[j].ID
		}
		return items[i].NotAfter.Before(items[j].NotAfter)
	})
	return items, nil
}

// ListExpiredCRLs returns CRLs whose NextUpdate has passed, oldest expiry
// first.
func (s *Service) ListExpiredCRLs(ctx context.Context) ([]CRLSummary, error) {
	now := time.Now()
	page, err := s.QueryCRLs(ctx, ListCRLsRequest{ExpiresBefore: now})
	if err != nil {
		return nil, err
	}
	items := make([]CRLSummary, 0)
	for _, crl := range page.Items {
		if crl.NextUpdate.Before(now) {
			items = append(items, crl)
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].NextUpdate.Equal(items[j].NextUpdate) {
			return items[i].ID < items[j].ID
		}
		return items[i].NextUpdate.Before(items[j].NextUpdate)
	})
	return items, nil
}
