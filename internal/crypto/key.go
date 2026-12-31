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
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"time"
)

func GetRSAKey(bits int) (*rsa.PrivateKey, *rsa.PublicKey, error) {
	privKey, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate rsa key: %w", err)
	}
	return privKey, &privKey.PublicKey, nil
}

func GetECDSAKey(curve elliptic.Curve) (*ecdsa.PrivateKey, *ecdsa.PublicKey, error) {
	if curve == nil {
		return nil, nil, fmt.Errorf("ecdsa curve is required")
	}
	privKey, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate ecdsa key: %w", err)
	}
	return privKey, &privKey.PublicKey, nil
}

func GetED25519Key() (ed25519.PrivateKey, ed25519.PublicKey, error) {
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate ed25519 key: %v", err)
	}
	return privKey, pubKey, nil
}

// PublicKeysEqual reports whether two public keys have the same PKIX encoding.
func PublicKeysEqual(a, b any) bool {
	derA, err := x509.MarshalPKIXPublicKey(a)
	if err != nil {
		return false
	}
	derB, err := x509.MarshalPKIXPublicKey(b)
	if err != nil {
		return false
	}
	return bytes.Equal(derA, derB)
}

// PrivateKeyPEMType is the PEM label for pkit's internal encrypted key format.
const PrivateKeyPEMType = "PKIT ENCRYPTED PRIVATE KEY"

func privateKeyAAD(publicKeyPEM []byte) []byte {
	h := sha256.New()
	h.Write([]byte("pkit-private-key-v1:"))
	h.Write(publicKeyPEM)
	return h.Sum(nil)
}

func marshalPrivateKey(priv any) (der []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			der = nil
			err = fmt.Errorf("failed to marshal private key: invalid key material")
		}
	}()
	der, err = x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal private key: %w", err)
	}
	return der, nil
}

func marshalPublicKey(pub any) (der []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			der = nil
			err = fmt.Errorf("failed to marshal public key: invalid key material")
		}
	}()
	der, err = x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %w", err)
	}
	return der, nil
}

// ReturnPrivPubPem marshals a key pair into an encrypted private key PEM and a
// public key PEM.
func ReturnPrivPubPem(privateKey any, publicKey any) ([]byte, []byte, error) {
	pubBytes, err := marshalPublicKey(publicKey)
	if err != nil {
		return nil, nil, err
	}
	pubPem, err := EncodeToPem(pubBytes, "PUBLIC KEY")
	if err != nil {
		return nil, nil, err
	}

	privBytes, err := marshalPrivateKey(privateKey)
	if err != nil {
		return nil, nil, err
	}
	masterKey, err := GetActiveDEK()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get active data encryption key: %w", err)
	}
	privBytesBlob, err := Encrypt(privBytes, masterKey, privateKeyAAD(pubPem))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encrypt private key: %w", err)
	}
	privBlobPem, err := EncodeToPem(privBytesBlob, PrivateKeyPEMType)
	if err != nil {
		return nil, nil, err
	}

	return privBlobPem, pubPem, nil
}

// MarshalKeys marshals a key pair into an encrypted private key PEM and a
// public key PEM.
func MarshalKeys(privKey, pubKey any) ([]byte, []byte, error) {
	pubBytes, err := marshalPublicKey(pubKey)
	if err != nil {
		return nil, nil, err
	}
	pubPem, err := EncodeToPem(pubBytes, "PUBLIC KEY")
	if err != nil {
		return nil, nil, err
	}

	privPem, err := EncryptPrivateKey(privKey, pubPem)
	if err != nil {
		return nil, nil, err
	}

	return privPem, pubPem, nil
}

// ParseKeys decrypts and parses a stored private key PEM and public key PEM.
func ParseKeys(privPem []byte, pubPem []byte) (any, any, error) {
	decryptedPrivKey, err := DecryptPrivateKey(privPem, pubPem)
	if err != nil {
		return nil, nil, err
	}
	pubKey, err := DecodeToPem(pubPem)
	if err != nil {
		return nil, nil, err
	}

	privateKey, err := x509.ParsePKCS8PrivateKey(decryptedPrivKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse private key: %w", err)
	}
	publicKey, err := x509.ParsePKIXPublicKey(pubKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	return privateKey, publicKey, nil
}

// EncryptPrivateKey marshals and encrypts a private key using the master key.
// publicKeyPEM binds the ciphertext to the matching public key.
func EncryptPrivateKey(priv any, publicKeyPEM []byte) ([]byte, error) {
	privBytes, err := marshalPrivateKey(priv)
	if err != nil {
		return nil, err
	}

	masterKey, err := GetActiveDEK()
	if err != nil {
		return nil, err
	}

	encryptedKey, err := Encrypt(privBytes, masterKey, privateKeyAAD(publicKeyPEM))
	if err != nil {
		return nil, err
	}

	return EncodeToPem(encryptedKey, PrivateKeyPEMType)
}

// DecryptPrivateKey decrypts an encrypted private key PEM using the master key.
func DecryptPrivateKey(privPem, publicKeyPEM []byte) ([]byte, error) {
	privKey, err := DecodeToPem(privPem)
	if err != nil {
		return nil, err
	}

	masterKey, err := GetActiveDEK()
	if err != nil {
		return nil, err
	}

	decryptedPrivKey, err := Decrypt(privKey, masterKey, privateKeyAAD(publicKeyPEM))
	if err != nil {
		return nil, err
	}

	return decryptedPrivKey, nil
}

// GenerateKeyName appends a Unix timestamp to the common name.
func GenerateKeyName(commonName string) string {
	return fmt.Sprintf("%s-%d", commonName, time.Now().Unix())
}
