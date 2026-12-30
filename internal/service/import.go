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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/tassok-wasi/pkit/internal/crypto"
	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/logger"
	"github.com/tassok-wasi/pkit/internal/pki"
	store "github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
)

// ImportKeyRequest describes an existing PEM private key to import. Encrypted
// PKCS#8 keys require Passphrase.
type ImportKeyRequest struct {
	Name          string `json:"name"`
	KeyType       string `json:"key_type"`
	PrivateKeyPEM string `json:"private_key_pem"`
	Passphrase    string `json:"passphrase"`
}

// ImportCertificateRequest describes an existing PEM certificate to import.
type ImportCertificateRequest struct {
	CertificatePEM string `json:"certificate_pem"`
	KeyID          string `json:"key_id"`
	IssuerID       string `json:"issuer_id"`
}

// ImportCRLRequest describes an existing PEM CRL to import.
type ImportCRLRequest struct {
	CRLPEM   string `json:"crl_pem"`
	IssuerID string `json:"issuer_id"`
}

// parseImportedPrivateKey parses an unencrypted PKCS#8, PKCS#1, or SEC1 private
// key PEM block, or a standard passphrase-encrypted PKCS#8 block.
func parseImportedPrivateKey(pemText, passphrase string) (stdcrypto.Signer, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemText)))
	if block == nil {
		return nil, pkgerr.Validation("invalid private key PEM: no PEM block found")
	}
	var parsed any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	case crypto.EncryptedPKCS8PEMType:
		if passphrase == "" {
			return nil, pkgerr.Validation("private key is passphrase-encrypted; a passphrase is required")
		}
		parsed, err = crypto.DecryptPKCS8PrivateKeyDER(block.Bytes, passphrase)
		if err != nil {
			return nil, pkgerr.Validation("failed to decrypt private key: %v", err)
		}
	case crypto.PrivateKeyPEMType:
		return nil, pkgerr.Validation("cannot import a pkit keystore-encrypted key; provide an unencrypted or passphrase-encrypted PEM private key")
	default:
		return nil, pkgerr.Validation("unsupported private key PEM type %q: expected PRIVATE KEY, ENCRYPTED PRIVATE KEY, RSA PRIVATE KEY, or EC PRIVATE KEY", block.Type)
	}
	if err != nil {
		return nil, pkgerr.Validation("failed to parse private key PEM: %v", err)
	}
	signer, ok := parsed.(stdcrypto.Signer)
	if !ok {
		return nil, pkgerr.Validation("private key does not implement crypto.Signer")
	}
	return signer, nil
}

func keyTypeFromPrivateKey(privateKey stdcrypto.Signer) string {
	switch key := privateKey.(type) {
	case *rsa.PrivateKey:
		return fmt.Sprintf("rsa-%d", key.N.BitLen())
	case *ecdsa.PrivateKey:
		return fmt.Sprintf("ecdsa-%d", key.Curve.Params().BitSize)
	case ed25519.PrivateKey:
		return "ed25519"
	default:
		return ""
	}
}

func validKeyType(keyType string) bool {
	switch keyType {
	case "rsa-2048", "rsa-4096", "ecdsa-256", "ecdsa-384", "ecdsa-521", "ed25519":
		return true
	default:
		return false
	}
}

// ImportKey parses an existing private key, encrypts it with the keystore DEK,
// and stores it as a key pair.
func (s *Service) ImportKey(ctx context.Context, req ImportKeyRequest) (sqlc.Key, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return sqlc.Key{}, pkgerr.Validation("key name cannot be empty")
	}
	signer, err := parseImportedPrivateKey(req.PrivateKeyPEM, req.Passphrase)
	if err != nil {
		return sqlc.Key{}, err
	}
	keyType := strings.ToLower(strings.TrimSpace(req.KeyType))
	if keyType == "" {
		keyType = keyTypeFromPrivateKey(signer)
	}
	if keyType == "" || !validKeyType(keyType) {
		return sqlc.Key{}, pkgerr.Validation("unsupported key type %q", req.KeyType)
	}

	publicKey := signer.Public()
	privBlobPEM, pubPEM, err := crypto.ReturnPrivPubPem(signer, publicKey)
	if err != nil {
		return sqlc.Key{}, pkgerr.Internal(err, "failed to encode imported key pair")
	}
	_, keySize, curve := publicKeyMetadata(publicKey)
	created, err := createWithIDRetry("keys", func() (sqlc.Key, error) {
		return s.q.CreateKeyPairWithMetadata(ctx, sqlc.CreateKeyPairWithMetadataParams{
			Name:                 name,
			Algorithm:            keyType,
			PrivateKeyPem:        string(privBlobPEM),
			PublicKeyPem:         string(pubPEM),
			KeyType:              nullString(keyType),
			KeySize:              keySize,
			Curve:                curve,
			PublicKeyFingerprint: nullString(publicKeyFingerprint(publicKey)),
		})
	})
	if err != nil {
		return sqlc.Key{}, dbError("key", err)
	}
	s.audit(ctx, AuditEventKeyImported, AuditEntityKey, created.ID, map[string]any{"name": created.Name, "algorithm": created.Algorithm})
	logger.Debug("key imported", "id", created.ID, "name", created.Name, "algorithm", created.Algorithm)
	return created, nil
}

// ImportCertificate stores an existing X.509 certificate, optionally linking it
// to a stored key and issuer.
func (s *Service) ImportCertificate(ctx context.Context, req ImportCertificateRequest) (sqlc.Certificate, error) {
	cert, err := crypto.ParseCertificate([]byte(strings.TrimSpace(req.CertificatePEM)))
	if err != nil {
		return sqlc.Certificate{}, pkgerr.Validation("invalid certificate PEM: %v", err)
	}

	certType := pki.TypeLeaf
	if cert.IsCA {
		if cert.CheckSignatureFrom(cert) == nil && cert.Issuer.String() == cert.Subject.String() {
			certType = pki.TypeRootCA
		} else {
			certType = pki.TypeIntermediate
		}
	}
	selfSigned := cert.Issuer.String() == cert.Subject.String()

	keyID := strings.TrimSpace(req.KeyID)
	if keyID != "" {
		keyRecord, err := s.q.GetKeyByID(ctx, keyID)
		if err != nil {
			return sqlc.Certificate{}, dbError("key", err)
		}
		_, storedPublicKey, err := parseKeyRecord(keyRecord)
		if err != nil {
			return sqlc.Certificate{}, wrapError(err, "failed to decrypt or parse key")
		}
		if !crypto.PublicKeysEqual(cert.PublicKey, storedPublicKey) {
			return sqlc.Certificate{}, pkgerr.Validation("certificate public key does not match key %s", keyID)
		}
	}

	issuerID := strings.TrimSpace(req.IssuerID)
	issuerSerial := ""
	if !selfSigned {
		var issuerRecord sqlc.Certificate
		if issuerID != "" {
			issuerRecord, err = s.getCertificateRecord(ctx, issuerID)
			if err != nil {
				return sqlc.Certificate{}, dbError("issuer certificate", err)
			}
		} else if candidate, findErr := s.findIssuerForCertificate(ctx, cert); findErr == nil {
			issuerRecord = candidate
			issuerID = candidate.ID
		} else if !pkgerr.IsKind(findErr, pkgerr.KindNotFound) {
			return sqlc.Certificate{}, findErr
		}
		if issuerID != "" {
			issuerCert, parseErr := parseCertificateRecord(issuerRecord)
			if parseErr != nil {
				return sqlc.Certificate{}, pkgerr.Internal(parseErr, "failed to parse issuer certificate")
			}
			if !issuerCert.IsCA {
				return sqlc.Certificate{}, pkgerr.Validation("issuer certificate is not a CA")
			}
			if sigErr := cert.CheckSignatureFrom(issuerCert); sigErr != nil {
				return sqlc.Certificate{}, pkgerr.Validation("certificate signature does not match issuer %s: %v", issuerID, sigErr)
			}
			issuerSerial = issuerRecord.SerialNumber
		}
	}

	var created sqlc.Certificate
	err = store.RunInTx(ctx, s.db, func(txQuerier sqlc.Querier) error {
		var txErr error
		created, txErr = s.storeCertificate(ctx, txQuerier, cert, certType, keyID, "", issuerSerial, issuerID)
		return txErr
	})
	if err != nil {
		return sqlc.Certificate{}, wrapError(err, "transaction failed, data rolled back")
	}
	s.audit(ctx, AuditEventCertificateImported, AuditEntityCertificate, created.ID, map[string]any{
		"common_name": created.CommonName,
		"type":        created.Type,
		"serial":      created.SerialNumber,
	})
	logger.Debug("certificate imported", "id", created.ID, "common_name", created.CommonName, "type", created.Type)
	return created, nil
}

// ImportCRL stores an existing X.509 CRL after verifying it against its issuer.
func (s *Service) ImportCRL(ctx context.Context, req ImportCRLRequest) (sqlc.Crl, error) {
	issuerID := strings.TrimSpace(req.IssuerID)
	if issuerID == "" {
		return sqlc.Crl{}, pkgerr.Validation("issuer ID is required to import a CRL")
	}
	parsedCRL, err := crypto.ParseCRL([]byte(strings.TrimSpace(req.CRLPEM)))
	if err != nil {
		return sqlc.Crl{}, pkgerr.Validation("invalid CRL PEM: %v", err)
	}
	issuerRecord, err := s.getCertificateRecord(ctx, issuerID)
	if err != nil {
		return sqlc.Crl{}, dbError("issuer certificate", err)
	}
	issuerCert, err := parseCertificateRecord(issuerRecord)
	if err != nil {
		return sqlc.Crl{}, pkgerr.Internal(err, "failed to parse issuer certificate")
	}
	if !issuerCert.IsCA {
		return sqlc.Crl{}, pkgerr.Validation("issuer certificate is not a CA")
	}
	if err := parsedCRL.CheckSignatureFrom(issuerCert); err != nil {
		return sqlc.Crl{}, pkgerr.Validation("CRL signature verification failed against issuer %s: %v", issuerID, err)
	}
	if parsedCRL.NextUpdate.IsZero() {
		return sqlc.Crl{}, pkgerr.Validation("CRL is missing NextUpdate")
	}
	if !parsedCRL.NextUpdate.After(parsedCRL.ThisUpdate) {
		return sqlc.Crl{}, pkgerr.Validation("CRL NextUpdate must be after ThisUpdate")
	}

	crlNumber := int64(1)
	if parsedCRL.Number != nil {
		if !parsedCRL.Number.IsInt64() || parsedCRL.Number.Int64() < 1 {
			return sqlc.Crl{}, pkgerr.Validation("CRL number must be a positive integer")
		}
		crlNumber = parsedCRL.Number.Int64()
	} else {
		latest, latestErr := s.q.GetLatestCRL(ctx, issuerRecord.ID)
		if latestErr == nil {
			crlNumber = latest.CrlNumber + 1
		} else if !errors.Is(latestErr, sql.ErrNoRows) {
			return sqlc.Crl{}, dbError("latest CRL", latestErr)
		}
	}

	canonicalPEM, err := crypto.EncodeToPem(parsedCRL.Raw, "X509 CRL")
	if err != nil {
		return sqlc.Crl{}, pkgerr.Internal(err, "failed to encode imported CRL")
	}

	var created sqlc.Crl
	err = store.RunInTx(ctx, s.db, func(txQuerier sqlc.Querier) error {
		var txErr error
		created, txErr = createWithIDRetry("crls", func() (sqlc.Crl, error) {
			return txQuerier.CreateCRL(ctx, sqlc.CreateCRLParams{
				Name:       formatCRLName(issuerCert.Subject.CommonName, issuerRecord.ID, crlNumber),
				CrlNumber:  crlNumber,
				IssuerID:   issuerRecord.ID,
				ThisUpdate: parsedCRL.ThisUpdate,
				NextUpdate: parsedCRL.NextUpdate,
				CrlPem:     string(canonicalPEM),
			})
		})
		if txErr != nil {
			return dbError("CRL", txErr)
		}
		for _, entry := range parsedCRL.RevokedCertificateEntries {
			var certID sql.NullString
			if existing, getErr := txQuerier.GetCertificateBySN(ctx, fmt.Sprintf("%x", entry.SerialNumber)); getErr == nil {
				certID = sql.NullString{String: existing.ID, Valid: true}
			}
			var reason sql.NullInt64
			if entry.ReasonCode != 0 {
				reason = sql.NullInt64{Int64: int64(entry.ReasonCode), Valid: true}
			}
			var revTime sql.NullTime
			if !entry.RevocationTime.IsZero() {
				revTime = sql.NullTime{Time: entry.RevocationTime.UTC(), Valid: true}
			}
			if txErr := txQuerier.CreateCRLEntry(ctx, sqlc.CreateCRLEntryParams{
				CrlID:            created.ID,
				CertificateID:    certID,
				SerialNumber:     fmt.Sprintf("%x", entry.SerialNumber),
				RevocationReason: reason,
				RevocationTime:   revTime,
				InvalidityDate:   parseInvalidityDate(entry.Extensions),
			}); txErr != nil {
				return pkgerr.Wrap(pkgerr.KindInternal, txErr, "failed to store CRL entry for %s", entry.SerialNumber.Text(16))
			}
		}
		return nil
	})
	if err != nil {
		return sqlc.Crl{}, err
	}
	s.audit(ctx, AuditEventCRLImported, AuditEntityCRL, created.ID, map[string]any{
		"issuer_id":  issuerRecord.ID,
		"crl_number": created.CrlNumber,
		"entries":    len(parsedCRL.RevokedCertificateEntries),
	})
	logger.Debug("CRL imported", "id", created.ID, "issuer_id", issuerRecord.ID, "crl_number", created.CrlNumber)
	return created, nil
}
