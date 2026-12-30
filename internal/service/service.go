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

// Package service is the application layer of pkit. It owns all database
// access and domain orchestration so that the CLI layer can stay thin: the
// commands only translate flags into requests and render results.
package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/tassok-wasi/pkit/internal/crypto"
	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
)

// Service coordinates persistence and PKI domain logic for CLI and GUI layers.
type Service struct {
	db          *sql.DB
	q           sqlc.Querier
	auditActor  string
	auditSource AuditSource

	maintenanceMu       sync.Mutex
	notifyMu            sync.Mutex
	healthNotifications []Notification
	ephemeralNotify     []Notification
}

// New constructs a Service bound to a database handle and its querier.
func New(db *sql.DB, q sqlc.Querier) *Service {
	return &Service{db: db, q: q, auditSource: AuditSourceSystem}
}

// SetAuditContext configures the actor/source recorded on subsequent audit
// events (for example "cli", "gui", or "system").
func (s *Service) SetAuditContext(source AuditSource, actor string) {
	if source == "" {
		source = AuditSourceSystem
	}
	s.auditSource = source
	s.auditActor = actor
}

// getCertificateRecord fetches a certificate row by ID.
func (s *Service) getCertificateRecord(ctx context.Context, id string) (sqlc.Certificate, error) {
	return s.q.GetCertificateByID(ctx, id)
}

// parseCertificateRecord parses the PEM payload of a stored certificate.
func parseCertificateRecord(rec sqlc.Certificate) (*x509.Certificate, error) {
	return crypto.ParseCertificate([]byte(rec.CertificatePem))
}

// parseKeyRecord decrypts and parses the key pair stored in a key row.
func parseKeyRecord(rec sqlc.Key) (privateKey any, publicKey any, err error) {
	if err := ensureKeyUsable(rec, "used for cryptography"); err != nil {
		return nil, nil, err
	}
	return crypto.ParseKeys([]byte(rec.PrivateKeyPem), []byte(rec.PublicKeyPem))
}

// resolveIssuer loads and validates the issuing certificate and its private key.
// It returns the parsed issuer certificate, the issuer private key, the issuer
// serial number, and the issuer certificate ID for storage on the issued cert.
func (s *Service) resolveIssuer(ctx context.Context, issuerID string) (*x509.Certificate, any, string, string, error) {
	issuerDBCert, err := s.q.GetCertificateByID(ctx, issuerID)
	if err != nil {
		return nil, nil, "", "", dbError("issuer certificate", err)
	}

	issuerCert, err := parseCertificateRecord(issuerDBCert)
	if err != nil {
		return nil, nil, "", "", pkgerr.Internal(err, "failed to parse issuer certificate")
	}
	if issuerDBCert.IsRevoked.Valid && issuerDBCert.IsRevoked.Int64 == 1 {
		return nil, nil, "", "", pkgerr.Validation("issuer certificate is revoked")
	}
	if !issuerCert.IsCA {
		return nil, nil, "", "", pkgerr.Validation("issuer certificate is not a CA")
	}

	if !issuerDBCert.KeyID.Valid || issuerDBCert.KeyID.String == "" {
		return nil, nil, "", "", pkgerr.Validation("issuer certificate has no associated stored key")
	}
	issuerKeys, err := s.q.GetKeyByID(ctx, issuerDBCert.KeyID.String)
	if err != nil {
		return nil, nil, "", "", dbError("issuer key", err)
	}
	issuerPrivateKey, _, err := parseKeyRecord(issuerKeys)
	if err != nil {
		return nil, nil, "", "", wrapError(err, "failed to decrypt issuer key")
	}

	return issuerCert, issuerPrivateKey, issuerDBCert.SerialNumber, issuerDBCert.ID, nil
}

// nullString returns a valid NullString only when value is non-empty.
func nullString(value string) sql.NullString {
	return sql.NullString{String: value, Valid: value != ""}
}

// nullStringSlice stores a deterministic comma-separated representation.
func nullStringSlice(values []string) sql.NullString {
	if len(values) == 0 {
		return sql.NullString{}
	}
	cp := append([]string(nil), values...)
	sort.Strings(cp)
	return sql.NullString{String: strings.Join(cp, ","), Valid: true}
}

// subjectColumns extracts the flat subject fields stored for GUI filtering.
func subjectColumns(subject pkix.Name) (organization, organizationalUnit, locality, province, country sql.NullString) {
	return nullString(strings.Join(subject.Organization, ",")),
		nullString(strings.Join(subject.OrganizationalUnit, ",")),
		nullString(strings.Join(subject.Locality, ",")),
		nullString(strings.Join(subject.Province, ",")),
		nullString(strings.Join(subject.Country, ","))
}

// publicKeyMetadata derives display/filter metadata from a certificate or CSR key.
func publicKeyMetadata(publicKey any) (algorithm string, size sql.NullInt64, curve sql.NullString) {
	switch pub := publicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", sql.NullInt64{Int64: int64(pub.N.BitLen()), Valid: true}, sql.NullString{}
	case *ecdsa.PublicKey:
		return "ECDSA", sql.NullInt64{Int64: int64(pub.Curve.Params().BitSize), Valid: true}, nullString(pub.Curve.Params().Name)
	case ed25519.PublicKey:
		return "Ed25519", sql.NullInt64{Int64: 256, Valid: true}, sql.NullString{}
	default:
		return "", sql.NullInt64{}, sql.NullString{}
	}
}

// publicKeyFingerprint returns the SHA-256 fingerprint of a PKIX public key.
func publicKeyFingerprint(publicKey any) string {
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func signatureAlgorithmName(cert *x509.Certificate) string {
	if cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		return ""
	}
	return cert.SignatureAlgorithm.String()
}

type certificateSANRow struct {
	kind  string
	value string
}

func certificateSANRows(cert *x509.Certificate) []certificateSANRow {
	var rows []certificateSANRow
	for _, name := range cert.DNSNames {
		rows = append(rows, certificateSANRow{kind: "DNS", value: name})
	}
	for _, ip := range cert.IPAddresses {
		rows = append(rows, certificateSANRow{kind: "IP", value: ip.String()})
	}
	for _, email := range cert.EmailAddresses {
		rows = append(rows, certificateSANRow{kind: "EMAIL", value: email})
	}
	for _, uri := range cert.URIs {
		rows = append(rows, certificateSANRow{kind: "URI", value: uri.String()})
	}
	return rows
}

// storeCertificate persists a freshly issued certificate and its SAN rows.
func (s *Service) storeCertificate(ctx context.Context, q sqlc.Querier, cert *x509.Certificate, certType pki.CertType, keyID string, templateID string, issuerSerial string, issuerID string) (sqlc.Certificate, error) {
	certPem := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})

	skidHex := hex.EncodeToString(cert.SubjectKeyId)
	akidHex := hex.EncodeToString(cert.AuthorityKeyId)
	if akidHex == "" {
		// Fallback for self-signed root anchors.
		akidHex = skidHex
	}

	org, orgUnit, locality, province, country := subjectColumns(cert.Subject)
	keyAlg, keySize, curve := publicKeyMetadata(cert.PublicKey)

	var pathLen sql.NullInt64
	if cert.MaxPathLenZero {
		pathLen = sql.NullInt64{Int64: 0, Valid: true}
	} else if cert.MaxPathLen > 0 {
		pathLen = sql.NullInt64{Int64: int64(cert.MaxPathLen), Valid: true}
	}
	isCA := int64(0)
	if cert.IsCA {
		isCA = 1
	}

	created, err := createWithIDRetry("certificates", func() (sqlc.Certificate, error) {
		return q.CreateCertificate(ctx, sqlc.CreateCertificateParams{
			SerialNumber:       fmt.Sprintf("%x", cert.SerialNumber),
			CommonName:         cert.Subject.CommonName,
			Type:               string(certType),
			KeyID:              nullString(keyID),
			TemplateID:         nullString(templateID),
			IssuerSerialNumber: nullString(issuerSerial),
			IssuerID:           nullString(issuerID),
			Organization:       org,
			OrganizationalUnit: orgUnit,
			Locality:           locality,
			Province:           province,
			Country:            country,
			KeyAlgorithm:       nullString(keyAlg),
			KeySize:            keySize,
			Curve:              curve,
			SignatureAlgorithm: nullString(signatureAlgorithmName(cert)),
			IsCa:               isCA,
			PathLength:         pathLen,
			KeyUsage:           nullStringSlice(crypto.MarshalKeyUsage(cert.KeyUsage)),
			ExtendedKeyUsage:   nullStringSlice(crypto.MarshalExtKeyUsages(cert.ExtKeyUsage)),
			Skid:               skidHex,
			Akid:               akidHex,
			Status:             "ACTIVE",
			IsRevoked:          sql.NullInt64{Int64: 0, Valid: true},
			NotBefore:          cert.NotBefore,
			NotAfter:           cert.NotAfter,
			CertificatePem:     string(certPem),
		})
	})
	if err != nil {
		return sqlc.Certificate{}, dbError("certificate", err)
	}

	for _, san := range certificateSANRows(cert) {
		if err := q.CreateCertificateSAN(ctx, sqlc.CreateCertificateSANParams{
			CertificateID: created.ID,
			Kind:          san.kind,
			Value:         san.value,
		}); err != nil {
			return sqlc.Certificate{}, pkgerr.Wrap(pkgerr.KindInternal, err, "failed to store certificate SAN")
		}
	}
	return created, nil
}

// buildChain walks the AKID -> SKID pointers upward from the given certificate
// and returns the ordered list of parent certificates (excluding the leaf).
func (s *Service) buildChain(ctx context.Context, current *x509.Certificate) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate

	workingCert := current
	const maxChainDepth = 10
	for depth := range maxChainDepth {
		if workingCert.Subject.String() == workingCert.Issuer.String() {
			if depth == 0 {
				return nil, pkgerr.Validation("failed to build chain: provided certificate is itself a Root CA certificate")
			}
			break
		}

		if len(workingCert.AuthorityKeyId) == 0 {
			return nil, pkgerr.Validation("failed to build chain: %s lacks AKID", workingCert.Subject.CommonName)
		}
		parentDBCert, err := s.findIssuerForCertificate(ctx, workingCert)
		if err != nil {
			return nil, wrapError(err, "failed to fetch issuer certificate")
		}
		if parentDBCert.CommonName != "" && workingCert.Issuer.CommonName != "" && parentDBCert.CommonName != workingCert.Issuer.CommonName {
			return nil, pkgerr.Validation("failed to build chain: issuer mismatch for %s", workingCert.Subject.CommonName)
		}
		parentCert, err := parseCertificateRecord(parentDBCert)
		if err != nil {
			return nil, err
		}
		if workingCert.Issuer.String() != "" && parentCert.Subject.String() != workingCert.Issuer.String() {
			return nil, pkgerr.Validation("failed to build chain: issuer mismatch for %s", workingCert.Subject.CommonName)
		}

		chain = append(chain, parentCert)
		workingCert = parentCert
	}

	return chain, nil
}

// issuerAncestors returns the issuer certificate's own parents (closest first)
// so name constraints can be enforced across the whole chain. Missing ancestors
// (for example an imported intermediate whose root is not in this keystore) are
// tolerated; malformed chains are rejected.
func (s *Service) issuerAncestors(ctx context.Context, issuerCert *x509.Certificate) ([]*x509.Certificate, error) {
	if issuerCert == nil || issuerCert.Subject.String() == issuerCert.Issuer.String() {
		return nil, nil
	}
	chain, err := s.buildChain(ctx, issuerCert)
	if err != nil {
		if pkgerr.IsKind(err, pkgerr.KindNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return chain, nil
}

// findIssuerBySKID resolves an issuer from possibly shared SKIDs. Prefer the
// row whose common name matches the issuer name on the child certificate.
func (s *Service) findIssuerForCertificate(ctx context.Context, current *x509.Certificate) (sqlc.Certificate, error) {
	serial := fmt.Sprintf("%x", current.SerialNumber)
	if child, err := s.q.GetCertificateBySN(ctx, serial); err == nil && child.IssuerID.Valid && child.IssuerID.String != "" {
		if parent, err := s.q.GetCertificateByID(ctx, child.IssuerID.String); err == nil {
			return parent, nil
		} else if !errors.Is(err, sql.ErrNoRows) {
			return sqlc.Certificate{}, err
		}
	}
	return s.findIssuerBySKID(ctx, hex.EncodeToString(current.AuthorityKeyId), current.Issuer.CommonName)
}

// findIssuerBySKID resolves an issuer from possibly shared SKIDs. Prefer the
// row whose common name matches the issuer name on the child certificate.
func (s *Service) findIssuerBySKID(ctx context.Context, skidHex string, issuerCommonName string) (sqlc.Certificate, error) {
	candidates, err := s.q.GetCertificatesBySKID(ctx, skidHex)
	if err != nil {
		return sqlc.Certificate{}, err
	}
	if len(candidates) == 0 {
		return sqlc.Certificate{}, pkgerr.NotFound("issuer certificate")
	}
	for _, candidate := range candidates {
		if issuerCommonName == "" || candidate.CommonName == issuerCommonName {
			return candidate, nil
		}
	}
	return candidates[0], nil
}
