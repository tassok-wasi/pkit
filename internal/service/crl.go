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
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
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
)

// GenerateCRLRequest describes a CRL to generate for an issuer.
type GenerateCRLRequest struct {
	IssuerID string `json:"issuer_id"`
	TTL      string `json:"ttl"`
}

// ListCRLsRequest filters, sorts, and paginates a CRL listing.
type ListCRLsRequest struct {
	Limit         int       `json:"limit"`
	Offset        int       `json:"offset"`
	IssuerID      string    `json:"issuer_id"`
	ExpiresBefore time.Time `json:"expires_before"`
	ExpiresAfter  time.Time `json:"expires_after"`
	SortBy        string    `json:"sort_by"`
	SortDir       string    `json:"sort_dir"`
}

// GenerateCRL builds and signs a new revocation list for the given issuer.
func (s *Service) GenerateCRL(ctx context.Context, req GenerateCRLRequest) (sqlc.Crl, error) {
	return s.generateCRL(ctx, req, "")
}

func (s *Service) generateCRL(ctx context.Context, req GenerateCRLRequest, auditSource AuditSource) (sqlc.Crl, error) {
	issuerDBCert, err := s.getCertificateRecord(ctx, req.IssuerID)
	if err != nil {
		return sqlc.Crl{}, dbError("issuer certificate", err)
	}

	issuerCert, err := parseCertificateRecord(issuerDBCert)
	if err != nil {
		return sqlc.Crl{}, pkgerr.Internal(err, "failed to parse issuer certificate")
	}
	if !issuerCert.IsCA {
		return sqlc.Crl{}, pkgerr.Validation("failed to generate CRL: issuer is not a CA certificate")
	}
	if issuerDBCert.IsRevoked.Valid && issuerDBCert.IsRevoked.Int64 == 1 {
		return sqlc.Crl{}, pkgerr.Validation("failed to generate CRL: issuer itself is revoked")
	}
	now := time.Now()
	if now.Before(issuerCert.NotBefore) {
		return sqlc.Crl{}, pkgerr.Validation("failed to generate CRL: issuer certificate is not valid yet")
	}
	if now.After(issuerCert.NotAfter) {
		return sqlc.Crl{}, pkgerr.Validation("failed to generate CRL: issuer certificate has expired")
	}

	revokedCerts, err := s.q.ListAllRevokedCertificates(ctx, sql.NullString{String: issuerDBCert.SerialNumber, Valid: true})
	if err != nil {
		return sqlc.Crl{}, dbError("revoked certificates", err)
	}
	var nextCRLNumber int64 = 1
	latestCRL, err := s.q.GetLatestCRL(ctx, issuerDBCert.ID)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return sqlc.Crl{}, dbError("latest CRL", err)
		}
	} else {
		nextCRLNumber = latestCRL.CrlNumber + 1
	}

	if !issuerDBCert.KeyID.Valid || issuerDBCert.KeyID.String == "" {
		return sqlc.Crl{}, pkgerr.Validation("issuer certificate has no associated stored key")
	}
	issuerKey, err := s.q.GetKeyByID(ctx, issuerDBCert.KeyID.String)
	if err != nil {
		return sqlc.Crl{}, dbError("issuer key", err)
	}
	rawKey, _, err := parseKeyRecord(issuerKey)
	if err != nil {
		return sqlc.Crl{}, wrapError(err, "failed to decrypt or parse issuer key")
	}
	issuerPrivateKey, ok := rawKey.(stdcrypto.Signer)
	if !ok {
		return sqlc.Crl{}, pkgerr.Internal(errors.New("signer check failed"), "parsed private key does not implement crypto.Signer")
	}

	if strings.TrimSpace(req.TTL) == "" {
		defaultHours, err := s.GetSetting(ctx, SettingCRLDefaultValidityHours)
		if err != nil {
			return sqlc.Crl{}, wrapError(err, "failed to read default CRL validity setting")
		}
		req.TTL = defaultHours + "h"
	}
	ttlHours, err := util.ParseTTLToHours(req.TTL)
	if err != nil {
		return sqlc.Crl{}, pkgerr.Validation("invalid TTL value: %v", err)
	}
	nextUpdate := now.Add(time.Duration(ttlHours) * time.Hour)

	revokedInputs, err := mapRevokedCerts(revokedCerts, now)
	if err != nil {
		return sqlc.Crl{}, wrapError(err, "failed to map revoked certificates")
	}

	crlTemplate := x509.RevocationList{
		Number:              big.NewInt(nextCRLNumber),
		ThisUpdate:          now,
		NextUpdate:          nextUpdate,
		RevokedCertificates: revokedInputs,
	}

	crlDER, err := x509.CreateRevocationList(rand.Reader, &crlTemplate, issuerCert, issuerPrivateKey)
	if err != nil {
		return sqlc.Crl{}, pkgerr.Internal(err, "failed to sign CRL")
	}

	crlPEMBlock := pem.EncodeToMemory(&pem.Block{
		Type:  "X509 CRL",
		Bytes: crlDER,
	})

	var created sqlc.Crl
	err = store.RunInTx(ctx, s.db, func(txQuerier sqlc.Querier) error {
		var txErr error
		created, txErr = createWithIDRetry("crls", func() (sqlc.Crl, error) {
			return txQuerier.CreateCRL(ctx, sqlc.CreateCRLParams{
				Name:       formatCRLName(issuerCert.Subject.CommonName, issuerDBCert.ID, nextCRLNumber),
				CrlNumber:  nextCRLNumber,
				IssuerID:   issuerDBCert.ID,
				ThisUpdate: now,
				NextUpdate: nextUpdate,
				CrlPem:     string(crlPEMBlock),
			})
		})
		if txErr != nil {
			return pkgerr.Wrap(pkgerr.KindInternal, txErr, "failed to store CRL")
		}
		for _, rc := range revokedCerts {
			if txErr := txQuerier.CreateCRLEntry(ctx, sqlc.CreateCRLEntryParams{
				CrlID:            created.ID,
				CertificateID:    sql.NullString{String: rc.ID, Valid: rc.ID != ""},
				SerialNumber:     rc.SerialNumber,
				RevocationReason: rc.RevocationReason,
				RevocationTime:   rc.RevocationTime,
				InvalidityDate:   rc.InvalidityDate,
			}); txErr != nil {
				return pkgerr.Wrap(pkgerr.KindInternal, txErr, "failed to store CRL entry for %s", rc.SerialNumber)
			}
		}
		return nil
	})
	if err != nil {
		return sqlc.Crl{}, err
	}
	s.auditWithSource(ctx, auditSource, AuditEventCRLGenerated, AuditEntityCRL, created.ID, map[string]any{
		"issuer_id":  issuerDBCert.ID,
		"crl_number": created.CrlNumber,
		"entries":    len(revokedCerts),
	})
	logger.Debug("CRL generated", "id", created.ID, "issuer_id", issuerDBCert.ID, "crl_number", created.CrlNumber)
	return created, nil
}

// ListCRLs returns CRLs for the given issuer.
func (s *Service) ListCRLs(ctx context.Context, req ListCRLsRequest) ([]sqlc.Crl, error) {
	if req.IssuerID == "" {
		if req.Limit == 0 && req.Offset == 0 {
			crls, err := s.q.ListEveryCRL(ctx)
			if err != nil {
				return nil, dbError("CRLs", err)
			}
			return crls, nil
		}
		crls, err := s.q.ListAllCRLsEveryIssuer(ctx, sqlc.ListAllCRLsEveryIssuerParams{
			Limit:  int64(req.Limit),
			Offset: int64(req.Offset),
		})
		if err != nil {
			return nil, dbError("CRLs", err)
		}
		return crls, nil
	}
	if req.Limit == 0 && req.Offset == 0 {
		crls, err := s.q.ListAllCRLs(ctx, req.IssuerID)
		if err != nil {
			return nil, dbError("CRLs", err)
		}
		return crls, nil
	}

	crls, err := s.q.ListCRLs(ctx, sqlc.ListCRLsParams{
		IssuerID: req.IssuerID,
		Limit:    int64(req.Limit),
		Offset:   int64(req.Offset),
	})
	if err != nil {
		return nil, dbError("CRLs", err)
	}
	return crls, nil
}

// GetCRL returns the raw stored record for a CRL.
func (s *Service) GetCRL(ctx context.Context, id string) (sqlc.Crl, error) {
	rec, err := s.q.GetCRLByID(ctx, id)
	if err != nil {
		return sqlc.Crl{}, dbError("CRL", err)
	}
	return rec, nil
}

// GetParsedCRL returns the parsed X.509 revocation list for a stored record.
func (s *Service) GetParsedCRL(ctx context.Context, id string) (*x509.RevocationList, error) {
	rec, err := s.q.GetCRLByID(ctx, id)
	if err != nil {
		return nil, dbError("CRL", err)
	}
	crl, err := crypto.ParseCRL([]byte(rec.CrlPem))
	if err != nil {
		return nil, pkgerr.Internal(err, "failed to parse CRL")
	}
	return crl, nil
}

// VerifyCRL verifies the cryptographic signature of a CRL against its issuer.
func (s *Service) VerifyCRL(ctx context.Context, id string) (*x509.RevocationList, error) {
	crlRecord, err := s.q.GetCRLByID(ctx, id)
	if err != nil {
		return nil, dbError("CRL", err)
	}

	issuerDBCert, err := s.getCertificateRecord(ctx, crlRecord.IssuerID)
	if err != nil {
		return nil, dbError("issuer certificate", err)
	}

	parsedCRL, err := crypto.ParseCRL([]byte(crlRecord.CrlPem))
	if err != nil {
		return nil, pkgerr.Internal(err, "failed to parse CRL")
	}
	issuerCert, err := parseCertificateRecord(issuerDBCert)
	if err != nil {
		return nil, pkgerr.Internal(err, "failed to parse issuer certificate")
	}

	if err := parsedCRL.CheckSignatureFrom(issuerCert); err != nil {
		return nil, pkgerr.Validation("CRL cryptographic verification failed: signature mismatch: %v", err)
	}

	return parsedCRL, nil
}

// DeleteCRL removes a stored CRL and its entries (via ON DELETE CASCADE).
func (s *Service) DeleteCRL(ctx context.Context, id string) error {
	rec, err := s.q.GetCRLByID(ctx, id)
	if err != nil {
		return dbError("CRL", err)
	}
	if err := s.q.DeleteCRLByID(ctx, id); err != nil {
		return dbError("CRL", err)
	}
	s.audit(ctx, AuditEventCRLDeleted, AuditEntityCRL, id, map[string]any{
		"name":       rec.Name,
		"crl_number": rec.CrlNumber,
		"issuer_id":  rec.IssuerID,
	})
	logger.Debug("CRL deleted", "id", id)
	return nil
}

// ValidateCRL runs sanity and validity period checks on a stored CRL.
func (s *Service) ValidateCRL(ctx context.Context, id string) (pki.ValidationResult, error) {
	crl, err := s.GetParsedCRL(ctx, id)
	if err != nil {
		return pki.ValidationResult{}, err
	}
	return pki.ValidateCRL(crl), nil
}

// DiffCRLs compares two stored CRLs.
func (s *Service) DiffCRLs(ctx context.Context, id1, id2 string) (DiffResult, error) {
	rec1, err := s.q.GetCRLByID(ctx, id1)
	if err != nil {
		return DiffResult{}, dbError("CRL "+id1, err)
	}
	rec2, err := s.q.GetCRLByID(ctx, id2)
	if err != nil {
		return DiffResult{}, dbError("CRL "+id2, err)
	}

	crl1, err := crypto.ParseCRL([]byte(rec1.CrlPem))
	if err != nil {
		return DiffResult{}, pkgerr.Internal(err, "failed to parse CRL %s", id1)
	}
	crl2, err := crypto.ParseCRL([]byte(rec2.CrlPem))
	if err != nil {
		return DiffResult{}, pkgerr.Internal(err, "failed to parse CRL %s", id2)
	}

	return DiffResult{
		Name1: rec1.Name,
		Name2: rec2.Name,
		Diffs: pki.CompareCRLs(crl1, crl2),
	}, nil
}

// RenderCRL builds a CRL export artifact in PEM or DER format.
func (s *Service) RenderCRL(ctx context.Context, req ExportRequest) (export.Artifact, error) {
	crl, err := s.q.GetCRLByID(ctx, req.ID)
	if err != nil {
		return export.Artifact{}, dbError("CRL", err)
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
		data = []byte(crl.CrlPem)
	case "der":
		ext = ".der"
		block, _ := pem.Decode([]byte(crl.CrlPem))
		if block == nil {
			return export.Artifact{}, pkgerr.Internal(errors.New("decode failed"), "failed to decode PEM block into DER")
		}
		data = block.Bytes
	default:
		return export.Artifact{}, pkgerr.Unsupported("unsupported format %q: expected 'pem' or 'der'", req.Format)
	}

	defaultFilename := fmt.Sprintf("%s_crl", util.ToSnakeCase(crl.Name))
	filename := export.DefaultFilename(defaultFilename, ext)
	mime := "application/x-pem-file"
	if format == "der" {
		mime = "application/pkix-crl"
	}
	logger.Debug("CRL rendered for export", "id", crl.ID, "format", format)
	return export.Artifact{Filename: filename, Content: data, Mode: 0o644, Format: format, MimeType: mime}, nil
}

func mapRevokedCerts(revokedCerts []sqlc.Certificate, now time.Time) ([]pkix.RevokedCertificate, error) {
	var revokedInputs []pkix.RevokedCertificate

	// Object Identifiers for CRL Reason Code and Invalidity Date extensions.
	oidExtensionReasonCode := []int{2, 5, 29, 21}
	oidExtensionInvalidityDate := asn1.ObjectIdentifier{2, 5, 29, 24}

	for _, rc := range revokedCerts {
		serialInt := new(big.Int)
		_, success := serialInt.SetString(rc.SerialNumber, 16)
		if !success {
			_, success = serialInt.SetString(rc.SerialNumber, 10)
			if !success {
				return nil, pkgerr.Validation("failed to parse certificate serial number: %s", rc.SerialNumber)
			}
		}

		revTime := now
		if rc.RevocationTime.Valid {
			revTime = rc.RevocationTime.Time
		}

		var extensions []pkix.Extension

		if rc.RevocationReason.Valid && rc.RevocationReason.Int64 > 0 {
			// ASN.1 ENUMERATED value encoding for the reason code.
			reasonBytes := []byte{0x0a, 0x01, byte(rc.RevocationReason.Int64)}

			extensions = append(extensions, pkix.Extension{
				Id:       oidExtensionReasonCode,
				Critical: false,
				Value:    reasonBytes,
			})
		}

		if rc.InvalidityDate.Valid && !rc.InvalidityDate.Time.IsZero() {
			extensions = append(extensions, pkix.Extension{
				Id:       oidExtensionInvalidityDate,
				Critical: false,
				Value:    encodeGeneralizedTime(rc.InvalidityDate.Time.UTC()),
			})
		}

		revokedInputs = append(revokedInputs, pkix.RevokedCertificate{
			SerialNumber:   serialInt,
			RevocationTime: revTime,
			Extensions:     extensions,
		})
	}
	return revokedInputs, nil
}

// formatCRLName creates a unique identifier for an issuer and CRL number.
func formatCRLName(commonName, issuerID string, crlNumber int64) string {
	sanitizedName := strings.ReplaceAll(commonName, " ", "_")
	return fmt.Sprintf("%s_%s_crl_%d", sanitizedName, issuerID, crlNumber)
}

const generalizedTimeFormat = "20060102150405Z"

func encodeGeneralizedTime(t time.Time) []byte {
	value := t.UTC().Format(generalizedTimeFormat)
	raw := make([]byte, 0, len(value)+2)
	raw = append(raw, 0x18)
	if len(value) < 128 {
		raw = append(raw, byte(len(value)))
	} else {
		raw = append(raw, 0x81, byte(len(value)))
	}
	return append(raw, value...)
}

func decodeGeneralizedTime(raw []byte) (time.Time, error) {
	var parsed time.Time
	rest, err := asn1.UnmarshalWithParams(raw, &parsed, "generalized")
	if err != nil {
		return time.Time{}, err
	}
	if len(rest) != 0 {
		return time.Time{}, errors.New("trailing data after GeneralizedTime")
	}
	return parsed.UTC(), nil
}

func parseInvalidityDate(extensions []pkix.Extension) sql.NullTime {
	oid := asn1.ObjectIdentifier{2, 5, 29, 24}
	for _, ext := range extensions {
		if !ext.Id.Equal(oid) {
			continue
		}
		if parsed, err := decodeGeneralizedTime(ext.Value); err == nil {
			return sql.NullTime{Time: parsed, Valid: true}
		}
	}
	return sql.NullTime{}
}
