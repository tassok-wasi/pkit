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
	"strings"
	"time"

	"github.com/tassok-wasi/pkit/internal/crypto"
	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/logger"
	"github.com/tassok-wasi/pkit/internal/pki"
	store "github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/internal/util"
)

// CrossSignRequest describes issuing a cross-signed or bridge certificate for
// an existing certificate's subject and public key under a different issuer.
type CrossSignRequest struct {
	ID       string `json:"id"`
	IssuerID string `json:"issuer_id"`
	TTL      string `json:"ttl,omitempty"`
}

// CrossSignCertificate creates a new certificate with the same subject,
// public key, and extensions as an existing certificate, signed by another
// issuer CA. The original certificate is left unchanged.
func (s *Service) CrossSignCertificate(ctx context.Context, req CrossSignRequest) (sqlc.Certificate, error) {
	dbCert, err := s.getCertificateRecord(ctx, req.ID)
	if err != nil {
		return sqlc.Certificate{}, dbError("certificate", err)
	}
	issuerID := strings.TrimSpace(req.IssuerID)
	if issuerID == "" {
		return sqlc.Certificate{}, pkgerr.Validation("issuer ID is required for cross-signing")
	}
	if issuerID == dbCert.ID {
		return sqlc.Certificate{}, pkgerr.Validation("a certificate cannot cross-sign itself")
	}
	if dbCert.IssuerID.Valid && dbCert.IssuerID.String == issuerID {
		return sqlc.Certificate{}, pkgerr.Validation("issuer %s is already the issuer of certificate %s", issuerID, dbCert.ID)
	}
	cert, err := parseCertificateRecord(dbCert)
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Internal(err, "failed to parse certificate")
	}
	issuerCert, issuerKey, issuerSerial, issuerRecordID, err := s.resolveIssuer(ctx, issuerID)
	if err != nil {
		return sqlc.Certificate{}, err
	}
	if time.Now().After(issuerCert.NotAfter) {
		return sqlc.Certificate{}, pkgerr.Validation("issuer certificate has expired")
	}
	issuerAncestors, err := s.issuerAncestors(ctx, issuerCert)
	if err != nil {
		return sqlc.Certificate{}, err
	}

	certType := pki.CertType(dbCert.Type)
	ttlHours := int(cert.NotAfter.Sub(cert.NotBefore).Hours())
	if strings.TrimSpace(req.TTL) != "" {
		parsed, err := util.ParseTTLToHours(req.TTL)
		if err != nil {
			return sqlc.Certificate{}, pkgerr.Validation("invalid TTL value: %v", err)
		}
		ttlHours = parsed
	} else {
		remaining := int(time.Until(issuerCert.NotAfter).Hours())
		if remaining < 1 {
			return sqlc.Certificate{}, pkgerr.Validation("issuer certificate expires too soon to cross-sign")
		}
		if ttlHours > remaining {
			ttlHours = remaining
		}
	}

	var pathLen *int
	if certType == pki.TypeIntermediate || certType == pki.TypeRootCA {
		if cert.MaxPathLenZero {
			zero := 0
			pathLen = &zero
		} else if cert.MaxPathLen > 0 {
			pl := cert.MaxPathLen
			pathLen = &pl
		}
	}

	keyUsages, err := crypto.ParseKeyUsages(crypto.MarshalKeyUsage(cert.KeyUsage))
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Internal(err, "failed to map existing key usage")
	}
	extKeyUsages, err := crypto.ParseExtKeyUsages(crypto.MarshalExtKeyUsages(cert.ExtKeyUsage))
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Internal(err, "failed to map existing extended key usage")
	}

	nameConstraints := nameConstraintsFromCert(cert)
	policyOIDs := policyOIDsFromCert(cert)
	inhibitAnyPolicy := inhibitAnyPolicyFromCert(cert)
	if certType == pki.TypeRootCA {
		// Cross-signing a root turns it into an intermediate-like CA under the
		// new issuer; keep its constraints and policies intact.
	}

	issueType := certType
	if issueType == pki.TypeRootCA {
		// A cross-signed root is issued like an intermediate CA under the new
		// issuer while retaining its original CA role in the keystore.
		issueType = pki.TypeIntermediate
	}
	newCert, err := pki.IssueCertificate(pki.CertOptions{
		Type:    issueType,
		Subject: cert.Subject,
		SANs: pki.SANs{
			DNSNames:       cert.DNSNames,
			EmailAddresses: cert.EmailAddresses,
			IPAddresses:    cert.IPAddresses,
			URIs:           cert.URIs,
		},
		TTLInHours: ttlHours,
		KeyPair: &pki.KeyPair{
			PublicKey: cert.PublicKey,
		},
		ParentCert:      issuerCert,
		ParentKey:       issuerKey,
		IssuerAncestors: issuerAncestors,
		Usages: &pki.KeyUsageConfig{
			KeyUsages:    keyUsages,
			ExtKeyUsages: extKeyUsages,
		},
		PathLen:               pathLen,
		CRLDistributionPoints: cert.CRLDistributionPoints,
		OCSPURLs:              cert.OCSPServer,
		CAIssuerURLs:          cert.IssuingCertificateURL,
		NameConstraints:       nameConstraints,
		PolicyOIDs:            policyOIDs,
		InhibitAnyPolicy:      inhibitAnyPolicy,
	})
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Validation("failed to cross-sign certificate: %v", err)
	}

	var created sqlc.Certificate
	err = store.RunInTx(ctx, s.db, func(txQuerier sqlc.Querier) error {
		var txErr error
		created, txErr = s.storeCertificate(ctx, txQuerier, newCert, certType, dbCert.KeyID.String, dbCert.TemplateID.String, issuerSerial, issuerRecordID)
		return txErr
	})
	if err != nil {
		return sqlc.Certificate{}, wrapError(err, "transaction failed, data rolled back")
	}
	s.audit(ctx, AuditEventCertificateIssued, AuditEntityCertificate, created.ID, map[string]any{
		"common_name":       created.CommonName,
		"type":              created.Type,
		"serial":            created.SerialNumber,
		"cross_signed_from": dbCert.ID,
		"issuer_cert_id":    issuerRecordID,
	})
	logger.Debug("certificate cross-signed", "id", created.ID, "from", dbCert.ID, "issuer", issuerRecordID)
	return created, nil
}

// CrossSignCertificateDetail cross-signs a certificate and returns a
// GUI-safe detail DTO.
func (s *Service) CrossSignCertificateDetail(ctx context.Context, req CrossSignRequest) (CertificateDetail, error) {
	created, err := s.CrossSignCertificate(ctx, req)
	if err != nil {
		return CertificateDetail{}, err
	}
	return s.GetCertificateDetail(ctx, created.ID)
}
