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
	"strconv"
	"strings"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/logger"
	"github.com/tassok-wasi/pkit/internal/pki"
)

// Bulk item statuses.
const (
	BulkStatusSucceeded = "succeeded"
	BulkStatusFailed    = "failed"
	BulkStatusSkipped   = "skipped"
)

// BulkRequest describes a set of entity IDs to act on and an optional reason.
type BulkRequest struct {
	IDs            []string   `json:"ids"`
	Reason         string     `json:"reason,omitempty"`
	InvalidityDate *time.Time `json:"invalidity_date,omitempty"`
	KeepKey        bool       `json:"keep_key,omitempty"`
	RotateKey      bool       `json:"rotate_key,omitempty"`
	KeyType        string     `json:"key_type,omitempty"`
}

// BulkItemResult reports the outcome for a single bulk item.
type BulkItemResult struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Action  string `json:"action"`
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
	NewID   string `json:"new_id,omitempty"`
}

// BulkResult summarizes a bulk operation.
type BulkResult struct {
	Succeeded int              `json:"succeeded"`
	Failed    int              `json:"failed"`
	Skipped   int              `json:"skipped"`
	Items     []BulkItemResult `json:"items"`
}

func normalizeBulkIDs(ids []string) ([]string, error) {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, pkgerr.Validation("at least one ID is required")
	}
	return out, nil
}

func (s *Service) bulk(ids []string, action string, fn func(id string) (name, newID string, err error)) BulkResult {
	result := BulkResult{Items: make([]BulkItemResult, 0, len(ids))}
	for _, id := range ids {
		name, newID, err := fn(id)
		item := BulkItemResult{ID: id, Name: name, Action: action, NewID: newID}
		if err != nil {
			item.Status = BulkStatusFailed
			item.Message = err.Error()
			result.Failed++
		} else {
			item.Status = BulkStatusSucceeded
			result.Succeeded++
		}
		result.Items = append(result.Items, item)
	}
	return result
}

// BulkRevokeCertificates revokes each certificate independently.
func (s *Service) BulkRevokeCertificates(ctx context.Context, req BulkRequest) (BulkResult, error) {
	ids, err := normalizeBulkIDs(req.IDs)
	if err != nil {
		return BulkResult{}, err
	}
	return s.bulk(ids, "revoke", func(id string) (string, string, error) {
		rec, getErr := s.getCertificateRecord(ctx, id)
		if getErr != nil {
			return "", "", dbError("certificate", getErr)
		}
		return rec.CommonName, "", s.RevokeCertificateWithOptions(ctx, id, RevokeOptions{Reason: req.Reason, InvalidityDate: req.InvalidityDate})
	}), nil
}

// BulkDeleteCertificates deletes each certificate independently.
func (s *Service) BulkDeleteCertificates(ctx context.Context, req BulkRequest) (BulkResult, error) {
	ids, err := normalizeBulkIDs(req.IDs)
	if err != nil {
		return BulkResult{}, err
	}
	return s.bulk(ids, "delete", func(id string) (string, string, error) {
		rec, getErr := s.getCertificateRecord(ctx, id)
		if getErr != nil {
			return "", "", dbError("certificate", getErr)
		}
		return rec.CommonName, "", s.DeleteCertificate(ctx, id)
	}), nil
}

// BulkDeleteCRLs deletes each CRL independently.
func (s *Service) BulkDeleteCRLs(ctx context.Context, req BulkRequest) (BulkResult, error) {
	ids, err := normalizeBulkIDs(req.IDs)
	if err != nil {
		return BulkResult{}, err
	}
	return s.bulk(ids, "delete", func(id string) (string, string, error) {
		rec, getErr := s.q.GetCRLByID(ctx, id)
		if getErr != nil {
			return "", "", dbError("CRL", getErr)
		}
		return rec.Name, "", s.DeleteCRL(ctx, id)
	}), nil
}

// BulkRenewCertificates renews each certificate independently and revokes the
// previous certificate for each success. Key reuse follows explicit request
// flags or the configured certificate.renewal_key_strategy setting.
func (s *Service) BulkRenewCertificates(ctx context.Context, req BulkRequest) (BulkResult, error) {
	ids, err := normalizeBulkIDs(req.IDs)
	if err != nil {
		return BulkResult{}, err
	}
	keepKey, err := s.resolveKeyStrategy(ctx, req.KeepKey, req.RotateKey)
	if err != nil {
		return BulkResult{}, err
	}
	return s.bulk(ids, "renew", func(id string) (string, string, error) {
		rec, getErr := s.getCertificateRecord(ctx, id)
		if getErr != nil {
			return "", "", dbError("certificate", getErr)
		}
		detail, renewErr := s.RenewCertificate(ctx, RenewCertificateRequest{ID: id, KeepKey: keepKey, KeyType: req.KeyType})
		if renewErr != nil {
			return rec.CommonName, "", renewErr
		}
		return detail.CommonName, detail.ID, nil
	}), nil
}

// resolveKeyStrategy applies explicit keep/rotate flags or falls back to the
// configured renewal key strategy setting.
func (s *Service) resolveKeyStrategy(ctx context.Context, keepKey, rotateKey bool) (bool, error) {
	if keepKey && rotateKey {
		return false, pkgerr.Validation("keep-key and rotate-key are mutually exclusive")
	}
	if keepKey {
		return true, nil
	}
	if rotateKey {
		return false, nil
	}
	raw, err := s.GetSetting(ctx, SettingRenewalKeyStrategy)
	if err != nil {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "reuse":
		return true, nil
	case "rotate", "":
		return false, nil
	default:
		return false, pkgerr.Validation("certificate.renewal_key_strategy setting %q must be rotate or reuse", raw)
	}
}

// BulkRejectCSRs rejects each pending CSR independently.
func (s *Service) BulkRejectCSRs(ctx context.Context, req BulkRequest) (BulkResult, error) {
	ids, err := normalizeBulkIDs(req.IDs)
	if err != nil {
		return BulkResult{}, err
	}
	return s.bulk(ids, "reject", func(id string) (string, string, error) {
		rec, getErr := s.q.GetCSRByID(ctx, id)
		if getErr != nil {
			return "", "", dbError("CSR", getErr)
		}
		return rec.CommonName, "", s.RejectCSR(ctx, id, req.Reason)
	}), nil
}

// BulkDeleteKeys deletes each key pair independently.
func (s *Service) BulkDeleteKeys(ctx context.Context, req BulkRequest) (BulkResult, error) {
	ids, err := normalizeBulkIDs(req.IDs)
	if err != nil {
		return BulkResult{}, err
	}
	return s.bulk(ids, "delete", func(id string) (string, string, error) {
		rec, getErr := s.q.GetKeyByID(ctx, id)
		if getErr != nil {
			return "", "", dbError("key", getErr)
		}
		return rec.Name, "", s.DeleteKey(ctx, id)
	}), nil
}

// RenewExpiringRequest configures bulk renewal; WithinDays <= 0 uses the
// certificate.renewal_window_days setting.
type RenewExpiringRequest struct {
	WithinDays int    `json:"within_days"`
	KeepKey    bool   `json:"keep_key,omitempty"`
	RotateKey  bool   `json:"rotate_key,omitempty"`
	KeyType    string `json:"key_type,omitempty"`
}

// RenewExpiringCertificates renews all certificates inside the renewal window.
// Root CA certificates are skipped because rotating a trust anchor requires an
// explicit operator decision.
func (s *Service) RenewExpiringCertificates(ctx context.Context, req RenewExpiringRequest) (BulkResult, error) {
	days := req.WithinDays
	if days <= 0 {
		raw, err := s.GetSetting(ctx, SettingRenewalWindowDays)
		if err != nil {
			return BulkResult{}, wrapError(err, "failed to read renewal window setting")
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || parsed <= 0 {
			return BulkResult{}, pkgerr.Validation("certificate renewal window setting %q must be a positive integer", raw)
		}
		days = parsed
	}

	keepKey, err := s.resolveKeyStrategy(ctx, req.KeepKey, req.RotateKey)
	if err != nil {
		return BulkResult{}, err
	}
	expiring, err := s.ListExpiringCertificates(ctx, time.Duration(days)*24*time.Hour)
	if err != nil {
		return BulkResult{}, err
	}
	result := BulkResult{Items: make([]BulkItemResult, 0, len(expiring))}
	for _, cert := range expiring {
		item := BulkItemResult{ID: cert.ID, Name: cert.CommonName, Action: "renew"}
		if cert.Type == string(pki.TypeRootCA) {
			item.Status = BulkStatusSkipped
			item.Message = "root CA renewal requires manual rotation"
			result.Skipped++
			result.Items = append(result.Items, item)
			continue
		}
		detail, renewErr := s.RenewCertificate(ctx, RenewCertificateRequest{ID: cert.ID, KeepKey: keepKey, KeyType: req.KeyType})
		if renewErr != nil {
			item.Status = BulkStatusFailed
			item.Message = renewErr.Error()
			result.Failed++
		} else {
			item.Status = BulkStatusSucceeded
			item.NewID = detail.ID
			result.Succeeded++
		}
		result.Items = append(result.Items, item)
	}
	logger.Debug("renewed expiring certificates", "succeeded", result.Succeeded, "failed", result.Failed, "skipped", result.Skipped)
	return result, nil
}

// RegenerateExpiredCRLs regenerates one fresh CRL for each issuer whose latest
// CRL has expired.
func (s *Service) RegenerateExpiredCRLs(ctx context.Context) (BulkResult, error) {
	expired, err := s.ListExpiredCRLs(ctx)
	if err != nil {
		return BulkResult{}, err
	}
	result := BulkResult{Items: make([]BulkItemResult, 0, len(expired))}
	seen := make(map[string]bool, len(expired))
	for _, crl := range expired {
		if seen[crl.IssuerID] {
			continue
		}
		seen[crl.IssuerID] = true
		item := BulkItemResult{ID: crl.ID, Name: crl.Name, Action: "regenerate_crl"}
		created, genErr := s.generateCRL(ctx, GenerateCRLRequest{IssuerID: crl.IssuerID}, "")
		if genErr != nil {
			item.Status = BulkStatusFailed
			item.Message = genErr.Error()
			result.Failed++
		} else {
			item.Status = BulkStatusSucceeded
			item.NewID = created.ID
			result.Succeeded++
		}
		result.Items = append(result.Items, item)
	}
	logger.Debug("regenerated expired CRLs", "succeeded", result.Succeeded, "failed", result.Failed)
	return result, nil
}
