// Copyright 2026 Tassok Imam Wasi
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package crypto

import (
	"crypto/ed25519"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"strings"
	"testing"
)

func TestEncryptedPKCS8RejectsMalformedInput(t *testing.T) {
	priv, _, err := GetED25519Key()
	if err != nil {
		t.Fatal(err)
	}
	der, err := EncryptPKCS8PrivateKeyDER(priv, "secret")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := DecryptPKCS8PrivateKeyDER(der, ""); err == nil {
		t.Fatal("empty passphrase must fail")
	}
	if _, err := DecryptPKCS8PrivateKeyDER([]byte("not-der"), "secret"); err == nil {
		t.Fatal("invalid DER must fail")
	}
	if _, err := DecryptPKCS8PrivateKeyPEM([]byte("not a pem"), "secret"); err == nil {
		t.Fatal("invalid PEM must fail")
	}
	wrongType := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := DecryptPKCS8PrivateKeyPEM(wrongType, "secret"); err == nil {
		t.Fatal("wrong PEM type must fail")
	}

	var info encryptedPrivateKeyInfo
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		t.Fatal(err)
	}
	// Wrong outer algorithm.
	badAlg, _ := asn1.Marshal(encryptedPrivateKeyInfo{
		EncryptionAlgorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 3}},
		EncryptedData:       info.EncryptedData,
	})
	if _, err := DecryptPKCS8PrivateKeyDER(badAlg, "secret"); err == nil {
		t.Fatal("unsupported outer algorithm must fail")
	}
	badParams, _ := asn1.Marshal(encryptedPrivateKeyInfo{
		EncryptionAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidPBES2,
			Parameters: asn1.RawValue{FullBytes: []byte{0x30, 0x00}},
		},
		EncryptedData: info.EncryptedData,
	})
	if _, err := DecryptPKCS8PrivateKeyDER(badParams, "secret"); err == nil {
		t.Fatal("invalid PBES2 parameters must fail")
	}
	// Unsupported KDF.
	badKDFParams, _ := asn1.Marshal(pbes2Params{
		KeyDerivationFunc: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 3}},
		EncryptionScheme:  pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC},
	})
	badKDF, _ := asn1.Marshal(encryptedPrivateKeyInfo{
		EncryptionAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidPBES2,
			Parameters: asn1.RawValue{FullBytes: badKDFParams},
		},
		EncryptedData: info.EncryptedData,
	})
	if _, err := DecryptPKCS8PrivateKeyDER(badKDF, "secret"); err == nil {
		t.Fatal("unsupported KDF must fail")
	}
	// Unsupported encryption scheme.
	badSchemeParams, _ := asn1.Marshal(pbes2Params{
		KeyDerivationFunc: pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2},
		EncryptionScheme:  pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 3}},
	})
	badScheme, _ := asn1.Marshal(encryptedPrivateKeyInfo{
		EncryptionAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidPBES2,
			Parameters: asn1.RawValue{FullBytes: badSchemeParams},
		},
		EncryptedData: info.EncryptedData,
	})
	if _, err := DecryptPKCS8PrivateKeyDER(badScheme, "secret"); err == nil {
		t.Fatal("unsupported encryption scheme must fail")
	}

	// Valid params but truncated ciphertext.
	var params pbes2Params
	if _, err := asn1.Unmarshal(info.EncryptionAlgorithm.Parameters.FullBytes, &params); err != nil {
		t.Fatal(err)
	}
	truncated, _ := asn1.Marshal(encryptedPrivateKeyInfo{
		EncryptionAlgorithm: info.EncryptionAlgorithm,
		EncryptedData:       []byte{1, 2, 3},
	})
	if _, err := DecryptPKCS8PrivateKeyDER(truncated, "secret"); err == nil {
		t.Fatal("invalid ciphertext length must fail")
	}
}

func TestPKCS8Helpers(t *testing.T) {
	if pbkdf2PRF(oidHMACWithSHA1) == nil || pbkdf2PRF(oidHMACWithSHA256) == nil ||
		pbkdf2PRF(oidHMACWithSHA384) == nil || pbkdf2PRF(oidHMACWithSHA512) == nil {
		t.Fatal("all PRF helpers must return a hash constructor")
	}
	if got := pbkdf2PRF(oidHMACWithSHA256)(); len(got.Sum(nil)) != sha256.Size {
		t.Fatal("SHA-256 PRF size mismatch")
	}
	if got := pbkdf2PRF(oidHMACWithSHA384)(); len(got.Sum(nil)) != sha512.Size384 {
		t.Fatal("SHA-384 PRF size mismatch")
	}
	if got := pbkdf2PRF(oidHMACWithSHA512)(); len(got.Sum(nil)) != sha512.Size {
		t.Fatal("SHA-512 PRF size mismatch")
	}
	if got := pbkdf2PRF(oidHMACWithSHA1)(); len(got.Sum(nil)) != sha1.Size {
		t.Fatal("SHA-1 PRF size mismatch")
	}

	if !aesCBCOID(16).Equal(oidAES128CBC) || !aesCBCOID(24).Equal(oidAES192CBC) || !aesCBCOID(32).Equal(oidAES256CBC) {
		t.Fatal("aesCBCOID mapping mismatch")
	}
	for _, tc := range []struct {
		oid  asn1.ObjectIdentifier
		size int
	}{
		{oidAES128CBC, 16},
		{oidAES192CBC, 24},
		{oidAES256CBC, 32},
	} {
		got, err := aesCBCKeyLen(tc.oid)
		if err != nil || got != tc.size {
			t.Fatalf("aesCBCKeyLen(%v) = %d, %v", tc.oid, got, err)
		}
	}
	if _, err := aesCBCKeyLen(asn1.ObjectIdentifier{1, 2, 3}); err == nil {
		t.Fatal("unknown AES OID must fail")
	}

	for _, bad := range [][]byte{nil, {}, {1, 2, 3}, {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 17}} {
		if _, err := pkcs7Unpad(bad, 16); err == nil {
			t.Errorf("pkcs7Unpad(%v) error = nil, want error", bad)
		}
	}
	if _, err := pkcs7Unpad([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, 16); err == nil {
		t.Fatal("padding byte 16 is valid only if all bytes are 16; mixed bytes must fail")
	}
}

func TestEnvelopeRejectsInvalidInputs(t *testing.T) {
	if _, err := DeriveKEK("password", nil, DefaultArgon2Params); err == nil {
		t.Fatal("empty salt must fail")
	}
	if _, err := DeriveKEK("password", make([]byte, SaltSize), Argon2Params{Time: 0, Memory: 1024, Threads: 1, KeyLen: 32}); err == nil {
		t.Fatal("zero time must fail")
	}
	if _, err := DeriveKEK("password", make([]byte, SaltSize), Argon2Params{Time: 1, Memory: 1024, Threads: 1, KeyLen: 16}); err == nil {
		t.Fatal("short key length must fail")
	}
	if _, err := UnwrapDEK(`{"v":1,"salt":"AAAA","time":1,"memory":1,"threads":1,"key_len":32,"nonce":"AAAA","ciphertext":"AAAA"}`, "pw"); err == nil {
		t.Fatal("invalid base64 must fail")
	}
	if _, err := UnwrapDEK(`{"v":99}`, "pw"); err == nil {
		t.Fatal("unsupported version must fail")
	}
	if _, err := RewrapDEK("not-json", "old", "new"); err == nil {
		t.Fatal("rewrap malformed envelope must fail")
	}
	if err := SetActiveDEK(make([]byte, 16)); err == nil {
		t.Fatal("short DEK must be rejected")
	}
}

func TestKeyHelpersRejectInvalidInput(t *testing.T) {
	if _, _, err := ReturnPrivPubPem("not-a-key", "not-a-key"); err == nil {
		t.Fatal("invalid key pair must fail")
	}
	if _, _, err := MarshalKeys("not-a-key", "not-a-key"); err == nil {
		t.Fatal("invalid key pair must fail")
	}
	if _, _, err := ParseKeys([]byte("bad"), []byte("bad")); err == nil {
		t.Fatal("invalid PEM must fail")
	}
	if _, _, err := GetRSAKey(512); err == nil {
		t.Fatal("RSA key below minimum size must fail")
	}
	if _, _, err := GetECDSAKey(nil); err == nil {
		t.Fatal("nil curve must fail")
	}
	if _, _, err := ReturnPrivPubPem(ed25519.PrivateKey("short"), ed25519.PublicKey("short")); err == nil {
		t.Fatal("invalid ed25519 key must fail")
	}
}

func TestEncryptDecryptAADMismatch(t *testing.T) {
	key := make([]byte, 32)
	ciphertext, err := Encrypt([]byte("payload"), key, []byte("aad-one"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(ciphertext, key, []byte("aad-two")); err == nil {
		t.Fatal("decrypt with mismatched AAD must fail")
	}
	if _, err := Decrypt(ciphertext, key, nil); err == nil {
		t.Fatal("decrypt without AAD must fail")
	}
	if _, err := Decrypt([]byte{1, 2, 3}, key, nil); err == nil {
		t.Fatal("short ciphertext must fail")
	}
}

func TestDecodePemRejectsInvalid(t *testing.T) {
	if _, err := DecodeToPem([]byte("not pem")); err == nil {
		t.Fatal("invalid PEM must fail")
	}
	if _, err := ParseCertificate([]byte("not pem")); err == nil {
		t.Fatal("invalid certificate PEM must fail")
	}
	if _, err := ParseCSR("not pem"); err == nil {
		t.Fatal("invalid CSR PEM must fail")
	}
	if _, err := ParseCRL([]byte("not pem")); err == nil {
		t.Fatal("invalid CRL PEM must fail")
	}
	if _, err := EncodeToPem([]byte("x"), ""); err == nil {
		t.Fatal("empty PEM block type must fail")
	}
	if _, err := MarshalCertificate(nil); err == nil {
		t.Fatal("nil certificate must fail")
	}
}

func TestExtractAuthorityKeyIDErrors(t *testing.T) {
	if _, err := ExtractAuthorityKeyID(&x509.Certificate{}); err == nil {
		t.Fatal("missing AKID extension must fail")
	}
	bad := &x509.Certificate{Extensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 35}, Value: []byte{0xff}}}}
	if _, err := ExtractAuthorityKeyID(bad); err == nil {
		t.Fatal("malformed AKID extension must fail")
	}
}

func TestGetKeyDetailsUnknown(t *testing.T) {
	algo, size := GetKeyDetails("unknown")
	if !strings.Contains(algo, "Unknown") || size != "N/A" {
		t.Fatalf("GetKeyDetails unknown = %q, %q", algo, size)
	}
}
