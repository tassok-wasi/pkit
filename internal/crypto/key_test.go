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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestGetKeyGenerators(t *testing.T) {
	t.Run("GetRSAKey", func(t *testing.T) {
		bits := 2048
		priv, pub, err := GetRSAKey(bits)
		if err != nil {
			t.Fatalf("GetRSAKey failed: %v", err)
		}
		if priv == nil || pub == nil {
			t.Fatal("Returned RSA keys should not be nil")
		}
		if priv.N.BitLen() < bits-1 || priv.N.BitLen() > bits+1 {
			t.Errorf("Expected RSA key size close to %d, got %d", bits, priv.N.BitLen())
		}
		if !priv.PublicKey.Equal(pub) {
			t.Error("Public key mismatch from generated RSA private key")
		}
	})

	t.Run("GetECDSAKey", func(t *testing.T) {
		curve := elliptic.P256()
		priv, pub, err := GetECDSAKey(curve)
		if err != nil {
			t.Fatalf("GetECDSAKey failed: %v", err)
		}
		if priv == nil || pub == nil {
			t.Fatal("Returned ECDSA keys should not be nil")
		}
		if priv.Curve != curve {
			t.Errorf("Expected curve %v, got %v", curve, priv.Curve)
		}
		if !priv.PublicKey.Equal(pub) {
			t.Error("Public key mismatch from generated ECDSA private key")
		}
	})

	t.Run("GetED25519Key", func(t *testing.T) {
		priv, pub, err := GetED25519Key()
		if err != nil {
			t.Fatalf("GetED25519Key failed: %v", err)
		}
		if len(priv) != ed25519.PrivateKeySize {
			t.Errorf("Expected private key length %d, got %d", ed25519.PrivateKeySize, len(priv))
		}
		if len(pub) != ed25519.PublicKeySize {
			t.Errorf("Expected public key length %d, got %d", ed25519.PublicKeySize, len(pub))
		}
		if !priv.Public().(ed25519.PublicKey).Equal(pub) {
			t.Error("Public key mismatch from generated Ed25519 private key")
		}
	})
}

func TestPublicKeysEqual(t *testing.T) {
	rsaA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate rsa key: %v", err)
	}
	rsaB, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate second rsa key: %v", err)
	}
	ecA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ecdsa key: %v", err)
	}
	ecB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate second ecdsa key: %v", err)
	}
	edPubA, edPrivA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ed25519 key: %v", err)
	}
	edPubB, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate second ed25519 key: %v", err)
	}

	tests := []struct {
		name string
		a, b any
		want bool
	}{
		{"rsa same", &rsaA.PublicKey, &rsaA.PublicKey, true},
		{"rsa different", &rsaA.PublicKey, &rsaB.PublicKey, false},
		{"ecdsa same", &ecA.PublicKey, &ecA.PublicKey, true},
		{"ecdsa different", &ecA.PublicKey, &ecB.PublicKey, false},
		{"ed25519 same", edPubA, edPubA, true},
		{"ed25519 via private", edPubA, edPrivA.Public(), true},
		{"ed25519 different", edPubA, edPubB, false},
		{"different key types", &rsaA.PublicKey, &ecA.PublicKey, false},
		{"nil", nil, nil, false},
		{"invalid", "not-a-key", "not-a-key", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := PublicKeysEqual(tt.a, tt.b); got != tt.want {
				t.Fatalf("PublicKeysEqual() = %v, want %v", got, tt.want)
			}
		})
	}
}

// randReaderShim helps satisfy crypto/rand reader without global state mutation
type randReaderShim struct{}

func (randReaderShim) Read(b []byte) (int, error) {
	return rand.Reader.Read(b)
}

// requireMasterKey skips a test when no active DEK is available.
func requireMasterKey(t *testing.T) {
	t.Helper()
	if _, err := GetActiveDEK(); err != nil {
		t.Skipf("active data encryption key unavailable, skipping: %v", err)
	}
}

func TestGenerateKeyName(t *testing.T) {
	before := time.Now().Unix()
	name := GenerateKeyName("mykey")
	after := time.Now().Unix()

	if !strings.HasPrefix(name, "mykey-") {
		t.Fatalf("expected prefix %q, got %q", "mykey-", name)
	}

	suffix := strings.TrimPrefix(name, "mykey-")
	ts, err := strconv.ParseInt(suffix, 10, 64)
	if err != nil {
		t.Fatalf("suffix %q is not a valid integer: %v", suffix, err)
	}
	if ts < before || ts > after {
		t.Fatalf("timestamp %d not in range [%d, %d]", ts, before, after)
	}
}

func TestMarshalKeysRoundTrip(t *testing.T) {
	requireMasterKey(t)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	privPem, pubPem, err := MarshalKeys(priv, &priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalKeys error: %v", err)
	}
	if len(privPem) == 0 || len(pubPem) == 0 {
		t.Fatal("expected non-empty PEM output")
	}

	gotPriv, gotPub, err := ParseKeys(privPem, pubPem)
	if err != nil {
		t.Fatalf("ParseKeys error: %v", err)
	}

	rsaPriv, ok := gotPriv.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *rsa.PrivateKey, got %T", gotPriv)
	}
	if !rsaPriv.Equal(priv) {
		t.Fatal("decrypted private key does not match original")
	}

	rsaPub, ok := gotPub.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected *rsa.PublicKey, got %T", gotPub)
	}
	if !rsaPub.Equal(&priv.PublicKey) {
		t.Fatal("parsed public key does not match original")
	}
}

func TestReturnPrivPubPemRoundTrip(t *testing.T) {
	requireMasterKey(t)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	privPem, pubPem, err := ReturnPrivPubPem(priv, pub)
	if err != nil {
		t.Fatalf("ReturnPrivPubPem error: %v", err)
	}

	decrypted, err := DecryptPrivateKey(privPem, pubPem)
	if err != nil {
		t.Fatalf("DecryptPrivateKey error: %v", err)
	}
	parsedPriv, err := x509.ParsePKCS8PrivateKey(decrypted)
	if err != nil {
		t.Fatalf("failed to parse decrypted private key: %v", err)
	}
	edPriv, ok := parsedPriv.(ed25519.PrivateKey)
	if !ok {
		t.Fatalf("expected ed25519.PrivateKey, got %T", parsedPriv)
	}
	if !edPriv.Equal(priv) {
		t.Fatal("decrypted private key does not match original")
	}

	pubBytes, err := DecodeToPem(pubPem)
	if err != nil {
		t.Fatalf("DecodeToPem error: %v", err)
	}
	parsedPub, err := x509.ParsePKIXPublicKey(pubBytes)
	if err != nil {
		t.Fatalf("failed to parse public key: %v", err)
	}
	edPub, ok := parsedPub.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("expected ed25519.PublicKey, got %T", parsedPub)
	}
	if !edPub.Equal(pub) {
		t.Fatal("parsed public key does not match original")
	}
}

func TestEncryptDecryptPrivateKeyRoundTrip(t *testing.T) {
	requireMasterKey(t)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	encrypted, err := EncryptPrivateKey(priv, mustPublicPEMForTest(t, &priv.PublicKey))
	if err != nil {
		t.Fatalf("EncryptPrivateKey error: %v", err)
	}

	decrypted, err := DecryptPrivateKey(encrypted, mustPublicPEMForTest(t, &priv.PublicKey))
	if err != nil {
		t.Fatalf("DecryptPrivateKey error: %v", err)
	}

	parsed, err := x509.ParsePKCS8PrivateKey(decrypted)
	if err != nil {
		t.Fatalf("failed to parse decrypted key: %v", err)
	}
	ecPriv, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PrivateKey, got %T", parsed)
	}
	if !ecPriv.Equal(priv) {
		t.Fatal("decrypted private key does not match original")
	}
}

func TestDecryptPrivateKeyInvalidPEM(t *testing.T) {
	// Decoding fails before the master key is needed, so no skip guard here.
	if _, err := DecryptPrivateKey([]byte("not a pem"), nil); err == nil {
		t.Fatal("expected error for invalid PEM input")
	}
}

func TestEncryptPrivateKeyInvalidKey(t *testing.T) {
	if _, err := EncryptPrivateKey("not-a-key", nil); err == nil {
		t.Fatal("expected error for non-marshalable key")
	}
}

func mustPublicPEMForTest(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("failed to marshal public key: %v", err)
	}
	pemBytes, err := EncodeToPem(der, "PUBLIC KEY")
	if err != nil {
		t.Fatalf("failed to encode public key: %v", err)
	}
	return pemBytes
}

func TestDecryptPrivateKeyRejectsWrongPublicKey(t *testing.T) {
	requireMasterKey(t)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate second key: %v", err)
	}

	privPem, _, err := ReturnPrivPubPem(priv, &priv.PublicKey)
	if err != nil {
		t.Fatalf("ReturnPrivPubPem error: %v", err)
	}
	if _, err := DecryptPrivateKey(privPem, mustPublicPEMForTest(t, &other.PublicKey)); err == nil {
		t.Fatal("expected decryption to fail with a mismatched public key")
	}
}
