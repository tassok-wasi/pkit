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
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/tassok-wasi/pkit/internal/crypto"
	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/export"
	"github.com/tassok-wasi/pkit/internal/logger"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/util"

	"go.mozilla.org/pkcs7"
	"software.sslmate.com/src/go-pkcs12"
)

// ImportBundleRequest describes a certificate bundle to import. Data may be a
// PEM file containing one or more certificates (and optionally a private key),
// a PKCS#7 (.p7b) PEM/DER file, or a PKCS#12 (.p12) file.
type ImportBundleRequest struct {
	Data             []byte `json:"-"`
	Passphrase       string `json:"passphrase,omitempty"`
	KeyID            string `json:"key_id,omitempty"`
	IssuerID         string `json:"issuer_id,omitempty"`
	ImportPrivateKey bool   `json:"import_private_key,omitempty"`
	KeyName          string `json:"key_name,omitempty"`
}

// ImportBundleResult summarizes an imported certificate bundle.
type ImportBundleResult struct {
	Imported     int                 `json:"imported"`
	Skipped      int                 `json:"skipped"`
	Certificates []CertificateDetail `json:"certificates"`
	KeyID        string              `json:"key_id,omitempty"`
	ImportedKey  bool                `json:"imported_key"`
}

type parsedBundle struct {
	certs      []*x509.Certificate
	privateKey any
	keyPEM     string
	keyFromP12 bool
}

func parseCertificateBundle(data []byte, passphrase string) (*parsedBundle, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, pkgerr.Validation("bundle is empty")
	}
	bundle := &parsedBundle{}
	rest := trimmed
	decodedAny := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		decodedAny = true
		switch strings.ToUpper(strings.TrimSpace(block.Type)) {
		case "CERTIFICATE", "X509 CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, pkgerr.Validation("invalid certificate in bundle: %v", err)
			}
			bundle.certs = append(bundle.certs, cert)
		case "PKCS7", "PKCS #7":
			p7, err := pkcs7.Parse(block.Bytes)
			if err != nil {
				return nil, pkgerr.Validation("invalid PKCS#7 bundle: %v", err)
			}
			bundle.certs = append(bundle.certs, p7.Certificates...)
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", crypto.EncryptedPKCS8PEMType:
			if bundle.keyPEM == "" {
				bundle.keyPEM = string(pem.EncodeToMemory(block))
			}
		}
	}
	if !decodedAny {
		// Binary PKCS#7 DER.
		if p7, err := pkcs7.Parse(trimmed); err == nil && len(p7.Certificates) > 0 {
			bundle.certs = append(bundle.certs, p7.Certificates...)
			return dedupeBundleCerts(bundle), nil
		}
		// PKCS#12 (with private key or trust-store only).
		if privateKey, leaf, caCerts, err := pkcs12.DecodeChain(trimmed, passphrase); err == nil && leaf != nil {
			bundle.privateKey = privateKey
			bundle.keyFromP12 = privateKey != nil
			bundle.certs = append(bundle.certs, leaf)
			bundle.certs = append(bundle.certs, caCerts...)
			return dedupeBundleCerts(bundle), nil
		}
		if certs, err := pkcs12.DecodeTrustStore(trimmed, passphrase); err == nil && len(certs) > 0 {
			bundle.certs = append(bundle.certs, certs...)
			return dedupeBundleCerts(bundle), nil
		}
		return nil, pkgerr.Validation("unrecognized bundle format: expected PEM certificate(s), PKCS#7, or PKCS#12")
	}
	if len(bundle.certs) == 0 {
		if bundle.keyPEM != "" {
			return nil, pkgerr.Validation("bundle contains a private key but no certificate")
		}
		return nil, pkgerr.Validation("bundle contains no certificates")
	}
	return dedupeBundleCerts(bundle), nil
}

func dedupeBundleCerts(bundle *parsedBundle) *parsedBundle {
	seen := make(map[string]bool, len(bundle.certs))
	out := make([]*x509.Certificate, 0, len(bundle.certs))
	for _, cert := range bundle.certs {
		key := cert.SerialNumber.Text(16)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, cert)
	}
	bundle.certs = out
	return bundle
}

// ImportCertificateBundle imports a PEM chain, PKCS#7, or PKCS#12 bundle,
// ordering issuer certificates before their dependents and skipping
// certificates whose serial number already exists in the keystore.
func (s *Service) ImportCertificateBundle(ctx context.Context, req ImportBundleRequest) (ImportBundleResult, error) {
	bundle, err := parseCertificateBundle(req.Data, req.Passphrase)
	if err != nil {
		return ImportBundleResult{}, err
	}
	result := ImportBundleResult{Certificates: []CertificateDetail{}}

	keyID := strings.TrimSpace(req.KeyID)
	if req.ImportPrivateKey {
		if keyID != "" {
			return ImportBundleResult{}, pkgerr.Validation("--kid and --import-key cannot be used together")
		}
		keyPEM := bundle.keyPEM
		if keyPEM == "" && bundle.privateKey != nil {
			der, err := x509.MarshalPKCS8PrivateKey(bundle.privateKey)
			if err != nil {
				return ImportBundleResult{}, pkgerr.Internal(err, "failed to encode bundle private key")
			}
			keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		}
		if keyPEM == "" {
			return ImportBundleResult{}, pkgerr.Validation("bundle does not contain a private key to import")
		}
		keyName := strings.TrimSpace(req.KeyName)
		if keyName == "" {
			base := "imported_bundle_key"
			for _, cert := range bundle.certs {
				if !cert.IsCA {
					base = strings.TrimSuffix(util.ToSnakeCase(util.SanitizeFilename(cert.Subject.CommonName, "bundle")), "_")
					base += "_key"
					break
				}
			}
			if base == "_key" || base == "" {
				base = "imported_bundle_key"
			}
			keyName = base
			for i := 2; i <= 1000; i++ {
				if _, err := s.q.GetKeyByName(ctx, keyName); errors.Is(err, sql.ErrNoRows) {
					break
				} else if err != nil {
					return ImportBundleResult{}, dbError("key", err)
				}
				keyName = fmt.Sprintf("%s_%d", base, i)
			}
		}
		keyReq := ImportKeyRequest{Name: keyName, PrivateKeyPEM: keyPEM, Passphrase: req.Passphrase}
		if bundle.keyFromP12 {
			// PKCS#12 private keys are already decrypted; re-encode as plain PKCS#8.
			der, err := x509.MarshalPKCS8PrivateKey(bundle.privateKey)
			if err != nil {
				return ImportBundleResult{}, pkgerr.Internal(err, "failed to encode bundle private key")
			}
			keyReq.PrivateKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
			keyReq.Passphrase = ""
		}
		key, err := s.ImportKey(ctx, keyReq)
		if err != nil {
			return ImportBundleResult{}, err
		}
		keyID = key.ID
		result.KeyID = key.ID
		result.ImportedKey = true
	}

	// Index bundle certificates for issuer-first ordering.
	bySubject := make(map[string][]*x509.Certificate)
	for _, cert := range bundle.certs {
		bySubject[cert.Subject.String()] = append(bySubject[cert.Subject.String()], cert)
	}
	imported := make(map[string]bool)
	visiting := make(map[string]bool)
	reqKeyID := keyID
	reqIssuerID := strings.TrimSpace(req.IssuerID)

	var keyPub any
	if reqKeyID != "" {
		keyRec, err := s.q.GetKeyByID(ctx, reqKeyID)
		if err != nil {
			return ImportBundleResult{}, dbError("key", err)
		}
		_, keyPub, err = parseKeyRecord(keyRec)
		if err != nil {
			return ImportBundleResult{}, wrapError(err, "failed to decrypt or parse key")
		}
	}
	var issuerCertForOverride *x509.Certificate
	if reqIssuerID != "" {
		issuerCertForOverride, err = s.GetParsedCertificate(ctx, reqIssuerID)
		if err != nil {
			return ImportBundleResult{}, err
		}
	}

	var importCert func(cert *x509.Certificate) error
	importCert = func(cert *x509.Certificate) error {
		serial := cert.SerialNumber.Text(16)
		if imported[serial] {
			return nil
		}
		if visiting[serial] {
			return pkgerr.Validation("certificate bundle contains an issuer cycle at serial %s", serial)
		}
		visiting[serial] = true
		defer delete(visiting, serial)

		if existing, getErr := s.q.GetCertificateBySN(ctx, serial); getErr == nil {
			imported[serial] = true
			result.Skipped++
			if detail, detailErr := s.certificateDetailFromRecord(ctx, existing); detailErr == nil {
				result.Certificates = append(result.Certificates, detail)
			}
			return nil
		} else if !errors.Is(getErr, sql.ErrNoRows) {
			return dbError("certificate", getErr)
		}

		selfSigned := cert.Subject.String() == cert.Issuer.String() && cert.CheckSignatureFrom(cert) == nil
		if !selfSigned {
			for _, candidate := range bySubject[cert.Issuer.String()] {
				if cert.CheckSignatureFrom(candidate) != nil {
					continue
				}
				if err := importCert(candidate); err != nil {
					return err
				}
				break
			}
		}

		certKeyID := ""
		if reqKeyID != "" && keyPub != nil && crypto.PublicKeysEqual(cert.PublicKey, keyPub) {
			certKeyID = reqKeyID
		}
		certIssuerID := ""
		if reqIssuerID != "" && issuerCertForOverride != nil && cert.CheckSignatureFrom(issuerCertForOverride) == nil {
			certIssuerID = reqIssuerID
		}
		created, importErr := s.ImportCertificate(ctx, ImportCertificateRequest{
			CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
			KeyID:          certKeyID,
			IssuerID:       certIssuerID,
		})
		if importErr != nil {
			return importErr
		}
		imported[serial] = true
		result.Imported++
		detail, detailErr := s.certificateDetailFromRecord(ctx, created)
		if detailErr == nil {
			result.Certificates = append(result.Certificates, detail)
		}
		return nil
	}

	for _, cert := range bundle.certs {
		if err := importCert(cert); err != nil {
			return result, err
		}
	}
	logger.Debug("certificate bundle imported", "imported", result.Imported, "skipped", result.Skipped)
	return result, nil
}

// TrustBundleRequest describes a CA trust bundle export.
type TrustBundleRequest struct {
	ID        string `json:"id,omitempty"`
	Format    string `json:"format,omitempty"`
	RootsOnly bool   `json:"roots_only,omitempty"`
}

// RenderTrustBundle renders CA certificates as a PEM or PKCS#7 trust bundle
// suitable for installing in a system or application trust store. Without an
// ID, active CA certificates from the keystore are included; with an ID, the
// chain for that certificate is used.
func (s *Service) RenderTrustBundle(ctx context.Context, req TrustBundleRequest) (export.Artifact, error) {
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = "pem"
	}
	ext := ".pem"
	mime := "application/x-pem-file"
	switch format {
	case "pem":
	case "pkcs7":
		ext = ".p7b"
		mime = "application/pkcs7-mime"
	default:
		return export.Artifact{}, pkgerr.Unsupported("unsupported trust bundle format %q: expected 'pem' or 'pkcs7'", req.Format)
	}

	var certs []*x509.Certificate
	if strings.TrimSpace(req.ID) != "" {
		rec, err := s.getCertificateRecord(ctx, req.ID)
		if err != nil {
			return export.Artifact{}, dbError("certificate", err)
		}
		cert, err := parseCertificateRecord(rec)
		if err != nil {
			return export.Artifact{}, pkgerr.Internal(err, "failed to parse certificate")
		}
		if cert.IsCA {
			certs = append(certs, cert)
		}
		chain, err := s.buildChain(ctx, cert)
		if err != nil {
			if !cert.IsCA {
				return export.Artifact{}, err
			}
		}
		certs = append(certs, chain...)
	} else {
		records, err := s.q.ListCertificateRecords(ctx)
		if err != nil {
			return export.Artifact{}, dbError("certificates", err)
		}
		for _, rec := range records {
			if rec.IsRevoked.Valid && rec.IsRevoked.Int64 == 1 {
				continue
			}
			if !strings.EqualFold(rec.Type, string(pki.TypeRootCA)) && !strings.EqualFold(rec.Type, string(pki.TypeIntermediate)) {
				continue
			}
			cert, err := parseCertificateRecord(rec)
			if err != nil || !cert.IsCA {
				continue
			}
			certs = append(certs, cert)
		}
	}
	if req.RootsOnly {
		filtered := certs[:0]
		for _, cert := range certs {
			if cert.Subject.String() == cert.Issuer.String() && cert.CheckSignatureFrom(cert) == nil {
				filtered = append(filtered, cert)
			}
		}
		certs = filtered
	}
	// Deduplicate by serial and order roots before intermediates.
	seen := make(map[string]bool, len(certs))
	unique := make([]*x509.Certificate, 0, len(certs))
	for _, cert := range certs {
		serial := cert.SerialNumber.Text(16)
		if seen[serial] {
			continue
		}
		seen[serial] = true
		unique = append(unique, cert)
	}
	sort.SliceStable(unique, func(i, j int) bool {
		rootI := unique[i].Subject.String() == unique[i].Issuer.String()
		rootJ := unique[j].Subject.String() == unique[j].Issuer.String()
		if rootI != rootJ {
			return rootI
		}
		return unique[i].Subject.CommonName < unique[j].Subject.CommonName
	})
	if len(unique) == 0 {
		return export.Artifact{}, pkgerr.NotFound("CA certificates for trust bundle")
	}
	var data []byte
	var err error
	if format == "pkcs7" {
		data, err = pki.GetPKCS7Chain(nil, unique)
	} else {
		data, err = pki.GetPEMChain(nil, unique)
	}
	if err != nil {
		return export.Artifact{}, pkgerr.Internal(err, "failed to encode trust bundle")
	}
	filename := export.DefaultFilename("pkit_trust_bundle", ext)
	logger.Debug("trust bundle rendered", "format", format, "certificates", len(unique))
	return export.Artifact{Filename: filename, Content: data, Mode: 0o644, Format: format, MimeType: mime}, nil
}
