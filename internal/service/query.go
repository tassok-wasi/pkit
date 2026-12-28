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
	"sort"
	"strings"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
)

func validateListPagination(limit, offset int) error {
	if limit < 0 || offset < 0 {
		return pkgerr.Validation("limit and offset must not be negative")
	}
	return nil
}

func parseSortDir(dir string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(dir)) {
	case "", "asc":
		return false, nil
	case "desc":
		return true, nil
	default:
		return false, pkgerr.Validation("unsupported sort direction %q: expected asc or desc", dir)
	}
}

func paginateSlice[T any](items []T, limit, offset int) []T {
	if offset >= len(items) {
		return []T{}
	}
	items = items[offset:]
	if limit > 0 && limit < len(items) {
		items = items[:limit]
	}
	return items
}

func compareStrings(a, b string) int {
	la, lb := strings.ToLower(a), strings.ToLower(b)
	switch {
	case la < lb:
		return -1
	case la > lb:
		return 1
	default:
		return 0
	}
}

func compareTimes(a, b time.Time) int {
	switch {
	case a.Before(b):
		return -1
	case a.After(b):
		return 1
	default:
		return 0
	}
}

func stableIDCompare(idA, idB string, cmp int) int {
	if cmp != 0 {
		return cmp
	}
	switch {
	case idA < idB:
		return -1
	case idA > idB:
		return 1
	default:
		return 0
	}
}

// QueryCertificates returns filtered, sorted, paginated certificates with an
// accurate total count.
func (s *Service) QueryCertificates(ctx context.Context, req ListCertificatesRequest) (CertificatePage, error) {
	if err := validateListPagination(req.Limit, req.Offset); err != nil {
		return CertificatePage{}, err
	}
	desc, err := parseSortDir(req.SortDir)
	if err != nil {
		return CertificatePage{}, err
	}
	statusFilter := sql.NullString{String: req.Status, Valid: req.Status != ""}
	typeFilter := sql.NullString{String: req.Type, Valid: req.Type != ""}
	search := strings.TrimSpace(req.Search)
	searchFilter := sql.NullString{String: search, Valid: search != ""}

	certs, err := s.q.ListAllCertificates(ctx, sqlc.ListAllCertificatesParams{
		Status: statusFilter,
		Type:   typeFilter,
		Search: searchFilter,
	})
	if err != nil {
		return CertificatePage{}, dbError("certificates", err)
	}

	items := make([]CertificateSummary, 0, len(certs))
	for _, c := range certs {
		if req.IssuerID != "" && c.IssuerID.String != req.IssuerID {
			continue
		}
		if req.Algorithm != "" && !certificateAlgorithmMatches(req.Algorithm, c.KeyAlgorithm.String) {
			continue
		}
		if !req.ExpiresBefore.IsZero() && c.NotAfter.After(req.ExpiresBefore) {
			continue
		}
		if !req.ExpiresAfter.IsZero() && c.NotAfter.Before(req.ExpiresAfter) {
			continue
		}
		items = append(items, CertificateSummary{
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

	sortBy := strings.ToLower(strings.TrimSpace(req.SortBy))
	if sortBy == "" {
		sortBy = "created_at"
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		var cmp int
		switch sortBy {
		case "id":
			cmp = stableIDCompare(a.ID, b.ID, 0)
		case "common_name":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.CommonName, b.CommonName))
		case "serial_number":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.SerialNumber, b.SerialNumber))
		case "type":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.Type, b.Type))
		case "status":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.Status, b.Status))
		case "not_after":
			cmp = stableIDCompare(a.ID, b.ID, compareTimes(a.NotAfter, b.NotAfter))
		case "issuer_id":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.IssuerID, b.IssuerID))
		case "key_algorithm":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.KeyAlgorithm, b.KeyAlgorithm))
		case "created_at":
			cmp = stableIDCompare(a.ID, b.ID, compareTimes(a.CreatedAt, b.CreatedAt))
		default:
			cmp = 0
		}
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})
	if !isValidCertificateSort(sortBy) {
		return CertificatePage{}, pkgerr.Validation("unsupported certificate sort field %q", req.SortBy)
	}
	total := int64(len(items))
	return CertificatePage{
		Items:  paginateSlice(items, req.Limit, req.Offset),
		Total:  total,
		Limit:  req.Limit,
		Offset: req.Offset,
	}, nil
}

func certificateAlgorithmMatches(filter, stored string) bool {
	if strings.EqualFold(filter, stored) {
		return true
	}
	f := strings.ToLower(strings.TrimSpace(filter))
	switch {
	case strings.HasPrefix(f, "rsa"):
		return strings.EqualFold(stored, "RSA")
	case strings.HasPrefix(f, "ecdsa"):
		return strings.EqualFold(stored, "ECDSA")
	case strings.HasPrefix(f, "ed25519"):
		return strings.EqualFold(stored, "Ed25519")
	default:
		return false
	}
}

func isValidCertificateSort(sortBy string) bool {
	switch sortBy {
	case "id", "common_name", "serial_number", "type", "status", "not_after", "issuer_id", "key_algorithm", "created_at":
		return true
	default:
		return false
	}
}

// QueryCSRs returns filtered, sorted, paginated CSRs with an accurate total
// count.
func (s *Service) QueryCSRs(ctx context.Context, req ListCSRsRequest) (CSRPage, error) {
	if err := validateListPagination(req.Limit, req.Offset); err != nil {
		return CSRPage{}, err
	}
	desc, err := parseSortDir(req.SortDir)
	if err != nil {
		return CSRPage{}, err
	}
	statusFilter := sql.NullString{String: req.Status, Valid: req.Status != ""}
	search := strings.TrimSpace(req.Search)
	searchFilter := sql.NullString{String: search, Valid: search != ""}

	csrs, err := s.q.ListAllCSRs(ctx, sqlc.ListAllCSRsParams{
		Status: statusFilter,
		Search: searchFilter,
	})
	if err != nil {
		return CSRPage{}, dbError("CSRs", err)
	}
	items := make([]CSRSummary, 0, len(csrs))
	for _, c := range csrs {
		items = append(items, CSRSummary{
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
	sortBy := strings.ToLower(strings.TrimSpace(req.SortBy))
	if sortBy == "" {
		sortBy = "created_at"
	}
	if !isValidCSRSort(sortBy) {
		return CSRPage{}, pkgerr.Validation("unsupported CSR sort field %q", req.SortBy)
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		var cmp int
		switch sortBy {
		case "id":
			cmp = stableIDCompare(a.ID, b.ID, 0)
		case "common_name":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.CommonName, b.CommonName))
		case "status":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.Status, b.Status))
		case "key_algorithm":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.KeyAlgorithm, b.KeyAlgorithm))
		case "created_at":
			cmp = stableIDCompare(a.ID, b.ID, compareTimes(a.CreatedAt, b.CreatedAt))
		}
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})
	total := int64(len(items))
	return CSRPage{
		Items:  paginateSlice(items, req.Limit, req.Offset),
		Total:  total,
		Limit:  req.Limit,
		Offset: req.Offset,
	}, nil
}

func isValidCSRSort(sortBy string) bool {
	switch sortBy {
	case "id", "common_name", "status", "key_algorithm", "created_at":
		return true
	default:
		return false
	}
}

// QueryKeys returns sorted, paginated keys with an accurate total count.
func (s *Service) QueryKeys(ctx context.Context, req ListKeysRequest) (KeyPage, error) {
	if err := validateListPagination(req.Limit, req.Offset); err != nil {
		return KeyPage{}, err
	}
	desc, err := parseSortDir(req.SortDir)
	if err != nil {
		return KeyPage{}, err
	}
	keys, err := s.q.ListAllKeys(ctx)
	if err != nil {
		return KeyPage{}, dbError("keys", err)
	}
	statusFilter := strings.TrimSpace(req.Status)
	items := make([]KeySummary, 0, len(keys))
	for _, k := range keys {
		if statusFilter != "" && !strings.EqualFold(k.Status, statusFilter) {
			continue
		}
		items = append(items, KeySummary{
			ID:                   k.ID,
			Name:                 k.Name,
			Algorithm:            k.Algorithm,
			KeyType:              k.KeyType.String,
			KeySize:              intPtrFromNullInt64(k.KeySize),
			Curve:                k.Curve.String,
			PublicKeyFingerprint: k.PublicKeyFingerprint.String,
			Status:               k.Status,
			StatusChangedAt:      timePtrFromNullTime(k.StatusChangedAt),
			CreatedAt:            k.CreatedAt,
		})
	}
	sortBy := strings.ToLower(strings.TrimSpace(req.SortBy))
	if sortBy == "" {
		sortBy = "created_at"
	}
	if !isValidKeySort(sortBy) {
		return KeyPage{}, pkgerr.Validation("unsupported key sort field %q", req.SortBy)
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		var cmp int
		switch sortBy {
		case "id":
			cmp = stableIDCompare(a.ID, b.ID, 0)
		case "name":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.Name, b.Name))
		case "algorithm":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.Algorithm, b.Algorithm))
		case "status":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.Status, b.Status))
		case "key_type":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.KeyType, b.KeyType))
		case "created_at":
			cmp = stableIDCompare(a.ID, b.ID, compareTimes(a.CreatedAt, b.CreatedAt))
		}
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})
	total := int64(len(items))
	return KeyPage{
		Items:  paginateSlice(items, req.Limit, req.Offset),
		Total:  total,
		Limit:  req.Limit,
		Offset: req.Offset,
	}, nil
}

func isValidKeySort(sortBy string) bool {
	switch sortBy {
	case "id", "name", "algorithm", "status", "key_type", "created_at":
		return true
	default:
		return false
	}
}

func (s *Service) crlEntryCountMap(ctx context.Context) (map[string]int, error) {
	rows, err := s.q.CountCRLEntriesByCRL(ctx)
	if err != nil {
		return nil, dbError("CRL entries", err)
	}
	counts := make(map[string]int, len(rows))
	for _, row := range rows {
		counts[row.CrlID] = int(row.EntryCount)
	}
	return counts, nil
}

// QueryCRLs returns filtered, sorted, paginated CRL summaries with an accurate
// total count.
func (s *Service) QueryCRLs(ctx context.Context, req ListCRLsRequest) (CRLPage, error) {
	if err := validateListPagination(req.Limit, req.Offset); err != nil {
		return CRLPage{}, err
	}
	desc, err := parseSortDir(req.SortDir)
	if err != nil {
		return CRLPage{}, err
	}
	crls, err := s.ListCRLs(ctx, ListCRLsRequest{IssuerID: req.IssuerID})
	if err != nil {
		return CRLPage{}, err
	}
	counts, err := s.crlEntryCountMap(ctx)
	if err != nil {
		return CRLPage{}, err
	}
	items := make([]CRLSummary, 0, len(crls))
	for _, rec := range crls {
		if !req.ExpiresBefore.IsZero() && rec.NextUpdate.After(req.ExpiresBefore) {
			continue
		}
		if !req.ExpiresAfter.IsZero() && rec.NextUpdate.Before(req.ExpiresAfter) {
			continue
		}
		items = append(items, crlSummaryFromRecord(rec, counts[rec.ID]))
	}
	sortBy := strings.ToLower(strings.TrimSpace(req.SortBy))
	if sortBy == "" {
		sortBy = "created_at"
	}
	if !isValidCRLSort(sortBy) {
		return CRLPage{}, pkgerr.Validation("unsupported CRL sort field %q", req.SortBy)
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		var cmp int
		switch sortBy {
		case "id":
			cmp = stableIDCompare(a.ID, b.ID, 0)
		case "name":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.Name, b.Name))
		case "crl_number":
			switch {
			case a.CRLNumber < b.CRLNumber:
				cmp = -1
			case a.CRLNumber > b.CRLNumber:
				cmp = 1
			}
			cmp = stableIDCompare(a.ID, b.ID, cmp)
		case "issuer_id":
			cmp = stableIDCompare(a.ID, b.ID, compareStrings(a.IssuerID, b.IssuerID))
		case "this_update":
			cmp = stableIDCompare(a.ID, b.ID, compareTimes(a.ThisUpdate, b.ThisUpdate))
		case "next_update":
			cmp = stableIDCompare(a.ID, b.ID, compareTimes(a.NextUpdate, b.NextUpdate))
		case "created_at":
			cmp = stableIDCompare(a.ID, b.ID, compareTimes(a.CreatedAt, b.CreatedAt))
		}
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})
	total := int64(len(items))
	return CRLPage{
		Items:  paginateSlice(items, req.Limit, req.Offset),
		Total:  total,
		Limit:  req.Limit,
		Offset: req.Offset,
	}, nil
}

func isValidCRLSort(sortBy string) bool {
	switch sortBy {
	case "id", "name", "crl_number", "issuer_id", "this_update", "next_update", "created_at":
		return true
	default:
		return false
	}
}
