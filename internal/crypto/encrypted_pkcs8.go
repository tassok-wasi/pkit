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

package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

// EncryptedPKCS8PEMType is the standard PEM label for passphrase-encrypted
// PKCS#8 private keys (RFC 5958).
const EncryptedPKCS8PEMType = "ENCRYPTED PRIVATE KEY"

// pkcs8PBKDF2Iterations is the PBKDF2 work factor used for exported encrypted
// keys. It matches common OpenSSL 3 PBES2 defaults closely enough for broad
// interoperability while keeping export responsive.
const pkcs8PBKDF2Iterations = 210000

var (
	oidPBES2          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACWithSHA1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}
	oidAES128CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

type encryptedPrivateKeyInfo struct {
	EncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedData       []byte
}

type pbes2Params struct {
	KeyDerivationFunc pkix.AlgorithmIdentifier
	EncryptionScheme  pkix.AlgorithmIdentifier
}

type pbkdf2Params struct {
	Salt           []byte
	IterationCount int
	KeyLength      int                      `asn1:"optional"`
	PRF            pkix.AlgorithmIdentifier `asn1:"optional"`
}

func pbkdf2PRF(oid asn1.ObjectIdentifier) func() hash.Hash {
	switch {
	case oid.Equal(oidHMACWithSHA256):
		return sha256.New
	case oid.Equal(oidHMACWithSHA384):
		return sha512.New384
	case oid.Equal(oidHMACWithSHA512):
		return sha512.New
	default:
		return sha1.New
	}
}

func aesCBCOID(keyLen int) asn1.ObjectIdentifier {
	switch keyLen {
	case 16:
		return oidAES128CBC
	case 24:
		return oidAES192CBC
	default:
		return oidAES256CBC
	}
}

func aesCBCKeyLen(oid asn1.ObjectIdentifier) (int, error) {
	switch {
	case oid.Equal(oidAES128CBC):
		return 16, nil
	case oid.Equal(oidAES192CBC):
		return 24, nil
	case oid.Equal(oidAES256CBC):
		return 32, nil
	default:
		return 0, fmt.Errorf("unsupported PKCS#8 encryption scheme %s", oid.String())
	}
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	out := make([]byte, len(data)+padding)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padding)
	}
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid ciphertext length")
	}
	padding := int(data[len(data)-1])
	if padding == 0 || padding > blockSize || padding > len(data) {
		return nil, errors.New("invalid padding")
	}
	for _, b := range data[len(data)-padding:] {
		if int(b) != padding {
			return nil, errors.New("invalid padding")
		}
	}
	return data[:len(data)-padding], nil
}

// EncryptPKCS8PrivateKeyDER encodes priv as an encrypted PKCS#8 private key
// using PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC. The output is readable
// by OpenSSL and other standard PKI tools given the same passphrase.
func EncryptPKCS8PrivateKeyDER(priv any, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase cannot be empty")
	}
	plainDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal private key: %w", err)
	}

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("failed to generate salt: %w", err)
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("failed to generate IV: %w", err)
	}

	key := pbkdf2.Key([]byte(passphrase), salt, pkcs8PBKDF2Iterations, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	padded := pkcs7Pad(plainDER, aes.BlockSize)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)

	kdfParamsDER, err := asn1.Marshal(pbkdf2Params{
		Salt:           salt,
		IterationCount: pkcs8PBKDF2Iterations,
		KeyLength:      32,
		PRF:            pkix.AlgorithmIdentifier{Algorithm: oidHMACWithSHA256},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to encode PBKDF2 parameters: %w", err)
	}
	ivDER, err := asn1.Marshal(iv)
	if err != nil {
		return nil, fmt.Errorf("failed to encode IV: %w", err)
	}
	paramsDER, err := asn1.Marshal(pbes2Params{
		KeyDerivationFunc: pkix.AlgorithmIdentifier{
			Algorithm:  oidPBKDF2,
			Parameters: asn1.RawValue{FullBytes: kdfParamsDER},
		},
		EncryptionScheme: pkix.AlgorithmIdentifier{
			Algorithm:  oidAES256CBC,
			Parameters: asn1.RawValue{FullBytes: ivDER},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to encode PBES2 parameters: %w", err)
	}

	return asn1.Marshal(encryptedPrivateKeyInfo{
		EncryptionAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidPBES2,
			Parameters: asn1.RawValue{FullBytes: paramsDER},
		},
		EncryptedData: ciphertext,
	})
}

// DecryptPKCS8PrivateKeyDER decrypts a PBES2-encrypted PKCS#8 private key
// (PBKDF2 PRF with AES-CBC) and returns the parsed private key.
func DecryptPKCS8PrivateKeyDER(der []byte, passphrase string) (any, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase required for encrypted private key")
	}
	var info encryptedPrivateKeyInfo
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid encrypted PKCS#8 structure")
	}
	if !info.EncryptionAlgorithm.Algorithm.Equal(oidPBES2) {
		return nil, fmt.Errorf("unsupported PKCS#8 encryption algorithm %s", info.EncryptionAlgorithm.Algorithm)
	}
	var params pbes2Params
	rest, err = asn1.Unmarshal(info.EncryptionAlgorithm.Parameters.FullBytes, &params)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid PBES2 parameters")
	}
	if !params.KeyDerivationFunc.Algorithm.Equal(oidPBKDF2) {
		return nil, fmt.Errorf("unsupported PBES2 key derivation function %s", params.KeyDerivationFunc.Algorithm)
	}
	var kdf pbkdf2Params
	rest, err = asn1.Unmarshal(params.KeyDerivationFunc.Parameters.FullBytes, &kdf)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid PBKDF2 parameters")
	}
	if len(kdf.Salt) == 0 || kdf.IterationCount <= 0 {
		return nil, errors.New("invalid PBKDF2 salt or iteration count")
	}

	keyLen, err := aesCBCKeyLen(params.EncryptionScheme.Algorithm)
	if err != nil {
		return nil, err
	}
	if kdf.KeyLength > 0 && kdf.KeyLength != keyLen {
		return nil, errors.New("PBKDF2 key length does not match encryption scheme")
	}
	var iv []byte
	rest, err = asn1.Unmarshal(params.EncryptionScheme.Parameters.FullBytes, &iv)
	if err != nil || len(rest) != 0 || len(iv) != aes.BlockSize {
		return nil, errors.New("invalid AES-CBC IV")
	}

	prfOID := kdf.PRF.Algorithm
	if len(prfOID) == 0 {
		prfOID = oidHMACWithSHA1
	}
	if !prfOID.Equal(oidHMACWithSHA1) && !prfOID.Equal(oidHMACWithSHA256) && !prfOID.Equal(oidHMACWithSHA384) && !prfOID.Equal(oidHMACWithSHA512) {
		return nil, fmt.Errorf("unsupported PBKDF2 PRF %s", prfOID)
	}
	key := pbkdf2.Key([]byte(passphrase), kdf.Salt, kdf.IterationCount, keyLen, pbkdf2PRF(prfOID))
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	if len(info.EncryptedData) == 0 || len(info.EncryptedData)%aes.BlockSize != 0 {
		return nil, errors.New("invalid encrypted private key length")
	}
	plain := make([]byte, len(info.EncryptedData))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, info.EncryptedData)
	plain, err = pkcs7Unpad(plain, aes.BlockSize)
	if err != nil {
		return nil, errors.New("decryption failed: invalid passphrase or corrupted key")
	}
	priv, err := x509.ParsePKCS8PrivateKey(plain)
	if err != nil {
		return nil, errors.New("decryption failed: invalid passphrase or corrupted key")
	}
	return priv, nil
}

// EncryptPKCS8PrivateKeyPEM returns a PEM-encoded "ENCRYPTED PRIVATE KEY".
func EncryptPKCS8PrivateKeyPEM(priv any, passphrase string) ([]byte, error) {
	der, err := EncryptPKCS8PrivateKeyDER(priv, passphrase)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: EncryptedPKCS8PEMType, Bytes: der}), nil
}

// DecryptPKCS8PrivateKeyPEM decrypts a PEM-encoded encrypted PKCS#8 key.
func DecryptPKCS8PrivateKeyPEM(pemBytes []byte, passphrase string) (any, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || !strings.EqualFold(block.Type, EncryptedPKCS8PEMType) {
		return nil, errors.New("invalid encrypted private key PEM")
	}
	return DecryptPKCS8PrivateKeyDER(block.Bytes, passphrase)
}
