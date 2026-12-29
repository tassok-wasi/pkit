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
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tassok-wasi/pkit/internal/crypto"
	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/export"
	"github.com/tassok-wasi/pkit/internal/logger"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/internal/util"
)

// Key lifecycle statuses.
const (
	KeyStatusActive      = "ACTIVE"
	KeyStatusCompromised = "COMPROMISED"
	KeyStatusArchived    = "ARCHIVED"
	KeyStatusDestroyed   = "DESTROYED"
)

var keyStatusTransitions = map[string]map[string]bool{
	KeyStatusActive:      {KeyStatusCompromised: true, KeyStatusArchived: true, KeyStatusDestroyed: true},
	KeyStatusCompromised: {KeyStatusArchived: true, KeyStatusDestroyed: true},
	KeyStatusArchived:    {KeyStatusActive: true, KeyStatusDestroyed: true},
	KeyStatusDestroyed:   {},
}

func normalizeKeyStatus(status string) (string, error) {
	normalized := strings.ToUpper(strings.TrimSpace(status))
	if _, ok := keyStatusTransitions[normalized]; !ok {
		return "", pkgerr.Validation("unsupported key status %q", status)
	}
	return normalized, nil
}

func ensureKeyUsable(rec sqlc.Key, action string) error {
	switch rec.Status {
	case KeyStatusCompromised, KeyStatusDestroyed:
		return pkgerr.Validation("key %s is %s and cannot be %s", rec.ID, strings.ToLower(rec.Status), action)
	default:
		return nil
	}
}

// GenerateKeyRequest describes a key pair to generate.
type GenerateKeyRequest struct {
	KeyType string `json:"key_type"`
	Name    string `json:"name"`
}

// ListKeysRequest filters, sorts, and paginates a key listing.
type ListKeysRequest struct {
	Limit   int    `json:"limit"`
	Offset  int    `json:"offset"`
	Status  string `json:"status"`
	SortBy  string `json:"sort_by"`
	SortDir string `json:"sort_dir"`
}

// KeySummary is a normalized row for listing key pairs.
type KeySummary struct {
	ID                   string     `json:"id"`
	Name                 string     `json:"name"`
	Algorithm            string     `json:"algorithm"`
	KeyType              string     `json:"key_type"`
	KeySize              *int       `json:"key_size"`
	Curve                string     `json:"curve"`
	PublicKeyFingerprint string     `json:"public_key_fingerprint"`
	Status               string     `json:"status"`
	StatusChangedAt      *time.Time `json:"status_changed_at"`
	CreatedAt            time.Time  `json:"created_at"`
}

// ExportKeyRequest describes a key pair export to render. Encrypted exports a
// standard passphrase-encrypted PKCS#8 private key compatible with other PKI
// tools; otherwise the private key is exported unencrypted in PEM or DER.
type ExportKeyRequest struct {
	ID         string `json:"id"`
	Format     string `json:"format"`
	Encrypted  bool   `json:"encrypted"`
	Passphrase string `json:"passphrase"`
}

// createWithIDRetry retries inserts when the generated short ID collides.
func createWithIDRetry[T any](table string, fn func() (T, error)) (T, error) {
	var zero T
	for attempt := range 5 {
		_ = attempt
		value, err := fn()
		if err == nil {
			return value, nil
		}
		if !strings.Contains(err.Error(), "UNIQUE constraint failed: "+table+".id") {
			return zero, err
		}
	}
	return zero, pkgerr.Internal(nil, "failed to generate a unique ID for %s after retries", table)
}

// GenerateKey creates a new key pair and persists it.
func (s *Service) GenerateKey(ctx context.Context, req GenerateKeyRequest) (sqlc.Key, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return sqlc.Key{}, pkgerr.Validation("key name cannot be empty")
	}
	keyPair, err := pki.GetKey(pki.KeyType(req.KeyType))
	if err != nil {
		return sqlc.Key{}, pkgerr.Validation("invalid key type: %v", err)
	}

	privBlobPem, pubPem, err := crypto.ReturnPrivPubPem(keyPair.PrivateKey, keyPair.PublicKey)
	if err != nil {
		return sqlc.Key{}, pkgerr.Internal(err, "failed to encode generated key pair")
	}

	_, keySize, curve := publicKeyMetadata(keyPair.PublicKey)
	created, err := createWithIDRetry("keys", func() (sqlc.Key, error) {
		return s.q.CreateKeyPairWithMetadata(ctx, sqlc.CreateKeyPairWithMetadataParams{
			Name:                 name,
			Algorithm:            req.KeyType,
			PrivateKeyPem:        string(privBlobPem),
			PublicKeyPem:         string(pubPem),
			KeyType:              nullString(req.KeyType),
			KeySize:              keySize,
			Curve:                curve,
			PublicKeyFingerprint: nullString(publicKeyFingerprint(keyPair.PublicKey)),
		})
	})
	if err != nil {
		return sqlc.Key{}, dbError("key", err)
	}
	s.audit(ctx, AuditEventKeyCreated, AuditEntityKey, created.ID, map[string]any{"name": created.Name, "algorithm": created.Algorithm})
	logger.Debug("key generated", "id", created.ID, "name", created.Name, "algorithm", created.Algorithm)
	return created, nil
}

// resolveKey returns the requested key pair, or generates a new one named
// after the certificate when no key ID was supplied.
func (s *Service) resolveKey(ctx context.Context, keyID, commonName string, certType pki.CertType, keyType string) (sqlc.Key, bool, error) {
	if keyID != "" {
		key, err := s.q.GetKeyByID(ctx, keyID)
		if err != nil {
			return sqlc.Key{}, false, dbError("key", err)
		}
		return key, false, nil
	}
	if keyType == "" {
		keyType = string(pki.ED25519)
	}

	key, err := s.generateAutoKey(ctx, commonName, certType, keyType)
	if err != nil {
		return sqlc.Key{}, false, pkgerr.Wrap(pkgerr.KindInternal, err, "failed to generate key pair for certificate")
	}
	return key, true, nil
}

// generateAutoKey creates a key pair with a name derived from the certificate
// common name, adding a numeric suffix if that name is already taken.
func (s *Service) generateAutoKey(ctx context.Context, commonName string, certType pki.CertType, keyType string) (sqlc.Key, error) {
	base := autoKeyName(commonName, certType)
	name := base

	for suffix := 2; suffix <= 1000; suffix++ {
		_, err := s.q.GetKeyByName(ctx, name)
		if errors.Is(err, sql.ErrNoRows) {
			return s.GenerateKey(ctx, GenerateKeyRequest{KeyType: keyType, Name: name})
		}
		if err != nil {
			return sqlc.Key{}, dbError("key", err)
		}
		name = fmt.Sprintf("%s_%d", base, suffix)
	}

	return sqlc.Key{}, pkgerr.Internal(nil, "failed to find an available key name based on %q", base)
}

// autoKeyName builds a readable key name from a certificate common name.
func autoKeyName(commonName string, certType pki.CertType) string {
	base := util.ToSnakeCase(util.SanitizeFilename(commonName, ""))
	base = strings.ReplaceAll(base, ".", "_")
	base = strings.Trim(base, "_-")

	if base == "" {
		base = strings.ToLower(string(certType))
	}

	return base + "_key"
}

// ListKeys returns key pairs matching the given pagination.
func (s *Service) ListKeys(ctx context.Context, req ListKeysRequest) ([]KeySummary, error) {
	var summaries []KeySummary

	if req.Limit == 0 && req.Offset == 0 {
		keys, err := s.q.ListAllKeys(ctx)
		if err != nil {
			return nil, dbError("keys", err)
		}
		for _, k := range keys {
			summaries = append(summaries, KeySummary{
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
		return summaries, nil
	}

	keys, err := s.q.ListKeys(ctx, sqlc.ListKeysParams{
		Limit:  int64(req.Limit),
		Offset: int64(req.Offset),
	})
	if err != nil {
		return nil, dbError("keys", err)
	}
	for _, k := range keys {
		summaries = append(summaries, KeySummary{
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
	return summaries, nil
}

// GetKey returns the raw stored record for a key pair.
func (s *Service) GetKey(ctx context.Context, id string) (sqlc.Key, error) {
	rec, err := s.q.GetKeyByID(ctx, id)
	if err != nil {
		return sqlc.Key{}, dbError("key", err)
	}
	return rec, nil
}

// GetParsedKey returns the decrypted private key and public key for a record.
func (s *Service) GetParsedKey(ctx context.Context, id string) (privateKey any, publicKey any, err error) {
	rec, err := s.q.GetKeyByID(ctx, id)
	if err != nil {
		return nil, nil, dbError("key", err)
	}
	privateKey, publicKey, err = parseKeyRecord(rec)
	if err != nil {
		return nil, nil, wrapError(err, "failed to decrypt or parse key")
	}
	return privateKey, publicKey, nil
}

// ReadKey returns the decrypted private key and public key as PEM strings.
func (s *Service) ReadKey(ctx context.Context, id string) (privateKeyPEM, publicKeyPEM string, err error) {
	rec, err := s.q.GetKeyByID(ctx, id)
	if err != nil {
		return "", "", dbError("key", err)
	}
	if err := ensureKeyUsable(rec, "read"); err != nil {
		return "", "", err
	}

	decrypted, err := crypto.DecryptPrivateKey([]byte(rec.PrivateKeyPem), []byte(rec.PublicKeyPem))
	if err != nil {
		return "", "", pkgerr.Internal(err, "failed to decrypt private key")
	}

	privateKeyPEM = string(pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: decrypted,
	}))

	return privateKeyPEM, rec.PublicKeyPem, nil
}

// VerifyKey checks that a stored key pair's private and public halves match.
func (s *Service) VerifyKey(ctx context.Context, id string) error {
	key, err := s.q.GetKeyByID(ctx, id)
	if err != nil {
		return dbError("key", err)
	}

	privateKey, publicKey, err := parseKeyRecord(key)
	if err != nil {
		return wrapError(err, "failed to decrypt or parse key")
	}

	signer, ok := privateKey.(stdcrypto.Signer)
	if !ok {
		return pkgerr.Internal(nil, "parsed private key does not implement crypto.Signer")
	}
	if !crypto.PublicKeysEqual(signer.Public(), publicKey) {
		return pkgerr.Validation("cryptographic mismatch: stored private key does not match stored public key")
	}

	return nil
}

// RenameKey updates the friendly name of a key pair.
func (s *Service) RenameKey(ctx context.Context, id string, name string) error {
	newName := strings.TrimSpace(name)
	if newName == "" {
		return pkgerr.Validation("new key name cannot be empty")
	}

	if _, err := s.q.GetKeyByID(ctx, id); err != nil {
		return dbError("key", err)
	}

	if _, err := s.q.UpdateKeyName(ctx, sqlc.UpdateKeyNameParams{ID: id, Name: newName}); err != nil {
		return dbError("key", err)
	}
	s.audit(ctx, AuditEventKeyRenamed, AuditEntityKey, id, map[string]any{"name": newName})
	logger.Debug("key renamed", "id", id, "name", newName)
	return nil
}

// UpdateKeyStatus transitions a key's lifecycle status and records an audit
// event. DESTROYED is terminal.
func (s *Service) UpdateKeyStatus(ctx context.Context, id, status string) (KeyDetail, error) {
	newStatus, err := normalizeKeyStatus(status)
	if err != nil {
		return KeyDetail{}, err
	}
	rec, err := s.q.GetKeyByID(ctx, id)
	if err != nil {
		return KeyDetail{}, dbError("key", err)
	}
	if rec.Status == newStatus {
		return keyDetailFromRecord(rec), nil
	}
	if !keyStatusTransitions[rec.Status][newStatus] {
		return KeyDetail{}, pkgerr.Validation("invalid key status transition from %s to %s", rec.Status, newStatus)
	}
	updated, err := s.q.UpdateKeyStatus(ctx, sqlc.UpdateKeyStatusParams{ID: id, Status: newStatus})
	if err != nil {
		return KeyDetail{}, dbError("key", err)
	}
	s.audit(ctx, AuditEventKeyStatus, AuditEntityKey, id, map[string]any{
		"old_status": rec.Status,
		"new_status": newStatus,
	})
	logger.Debug("key status changed", "id", id, "old_status", rec.Status, "new_status", newStatus)
	return keyDetailFromRecord(updated), nil
}

// DeleteKey removes a key pair from the database.
func (s *Service) DeleteKey(ctx context.Context, id string) error {
	if _, err := s.q.GetKeyByID(ctx, id); err != nil {
		return dbError("key", err)
	}
	if err := s.q.DeleteKeyByID(ctx, id); err != nil {
		return dbError("key", err)
	}
	s.audit(ctx, AuditEventKeyDeleted, AuditEntityKey, id, nil)
	logger.Debug("key deleted", "id", id)
	return nil
}

// RenderKey builds private and public key export artifacts in PEM or DER.
func (s *Service) RenderKey(ctx context.Context, req ExportKeyRequest) (export.Artifact, export.Artifact, error) {
	key, err := s.q.GetKeyByID(ctx, req.ID)
	if err != nil {
		return export.Artifact{}, export.Artifact{}, dbError("key", err)
	}
	if err := ensureKeyUsable(key, "exported"); err != nil {
		return export.Artifact{}, export.Artifact{}, err
	}

	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = "pem"
	}
	ext := ".pem"
	mime := "application/x-pem-file"
	if format == "der" {
		ext = ".der"
		mime = "application/pkix-keyinfo"
	} else if format != "pem" {
		return export.Artifact{}, export.Artifact{}, pkgerr.Unsupported("unsupported format %q: expected 'pem' or 'der'", req.Format)
	}
	if req.Encrypted && req.Passphrase == "" {
		return export.Artifact{}, export.Artifact{}, pkgerr.Validation("passphrase is required for encrypted key export")
	}

	var privBytes, pubBytes []byte
	if format == "pem" {
		switch {
		case req.Encrypted:
			privateKey, _, err := parseKeyRecord(key)
			if err != nil {
				return export.Artifact{}, export.Artifact{}, wrapError(err, "failed to decrypt or parse key")
			}
			privBytes, err = crypto.EncryptPKCS8PrivateKeyPEM(privateKey, req.Passphrase)
			if err != nil {
				return export.Artifact{}, export.Artifact{}, pkgerr.Internal(err, "failed to encrypt private key")
			}
		default:
			decryptedPrivKey, err := crypto.DecryptPrivateKey([]byte(key.PrivateKeyPem), []byte(key.PublicKeyPem))
			if err != nil {
				return export.Artifact{}, export.Artifact{}, pkgerr.Internal(err, "failed to decrypt private key")
			}
			privBytes = pem.EncodeToMemory(&pem.Block{
				Type:  "PRIVATE KEY",
				Bytes: decryptedPrivKey,
			})
		}
		pubBytes = []byte(key.PublicKeyPem)
	} else {
		switch {
		case req.Encrypted:
			privateKey, _, err := parseKeyRecord(key)
			if err != nil {
				return export.Artifact{}, export.Artifact{}, wrapError(err, "failed to decrypt or parse key")
			}
			privBytes, err = crypto.EncryptPKCS8PrivateKeyDER(privateKey, req.Passphrase)
			if err != nil {
				return export.Artifact{}, export.Artifact{}, pkgerr.Internal(err, "failed to encrypt private key")
			}
		default:
			decryptedPrivKey, err := crypto.DecryptPrivateKey([]byte(key.PrivateKeyPem), []byte(key.PublicKeyPem))
			if err != nil {
				return export.Artifact{}, export.Artifact{}, pkgerr.Internal(err, "failed to decrypt private key")
			}
			privBytes = decryptedPrivKey
		}

		pubBlock, _ := pem.Decode([]byte(key.PublicKeyPem))
		if pubBlock == nil {
			return export.Artifact{}, export.Artifact{}, pkgerr.Internal(errors.New("decode failed"), "failed to decode public key PEM into DER")
		}
		pubBytes = pubBlock.Bytes
	}

	sanitizedBase := util.ToSnakeCase(util.SanitizeFilename(key.Name, "exported_key"))
	privateSuffix := "_private_key"
	if req.Encrypted {
		privateSuffix = "_encrypted_private_key"
	}
	privateArtifact := export.Artifact{
		Filename: sanitizedBase + privateSuffix + ext,
		Content:  privBytes,
		Mode:     0o600,
		Format:   format,
		MimeType: mime,
	}
	publicArtifact := export.Artifact{
		Filename: sanitizedBase + "_public_key" + ext,
		Content:  pubBytes,
		Mode:     0o644,
		Format:   format,
		MimeType: mime,
	}
	logger.Debug("key rendered for export", "id", key.ID, "format", format)
	return privateArtifact, publicArtifact, nil
}
