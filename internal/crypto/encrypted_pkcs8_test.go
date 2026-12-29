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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestEncryptedPKCS8RoundTrip(t *testing.T) {
	edPriv, _, err := GetED25519Key()
	if err != nil {
		t.Fatalf("GetED25519Key: %v", err)
	}
	pemBytes, err := EncryptPKCS8PrivateKeyPEM(edPriv, "correct horse battery staple")
	if err != nil {
		t.Fatalf("EncryptPKCS8PrivateKeyPEM: %v", err)
	}
	if !strings.Contains(string(pemBytes), "-----BEGIN ENCRYPTED PRIVATE KEY-----") {
		t.Fatalf("unexpected PEM header: %s", pemBytes)
	}
	decrypted, err := DecryptPKCS8PrivateKeyPEM(pemBytes, "correct horse battery staple")
	if err != nil {
		t.Fatalf("DecryptPKCS8PrivateKeyPEM: %v", err)
	}
	origDER, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	gotDER, _ := x509.MarshalPKCS8PrivateKey(decrypted)
	if string(origDER) != string(gotDER) {
		t.Fatal("decrypted key does not match original")
	}
	if _, err := DecryptPKCS8PrivateKeyPEM(pemBytes, "wrong passphrase"); err == nil {
		t.Fatal("expected wrong passphrase to fail")
	}
}

func TestEncryptedPKCS8OpenSSLInterop(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	edPriv, _, err := GetED25519Key()
	if err != nil {
		t.Fatalf("GetED25519Key: %v", err)
	}
	dir := t.TempDir()
	ours := filepath.Join(dir, "ours.pem")
	pemBytes, err := EncryptPKCS8PrivateKeyPEM(edPriv, "interop-secret")
	if err != nil {
		t.Fatalf("EncryptPKCS8PrivateKeyPEM: %v", err)
	}
	if err := os.WriteFile(ours, pemBytes, 0o600); err != nil {
		t.Fatalf("write ours.pem: %v", err)
	}
	cmd := exec.Command("openssl", "pkey", "-in", ours, "-passin", "pass:interop-secret", "-noout", "-text")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl could not read our encrypted key: %v\n%s", err, out)
	}

	theirs := filepath.Join(dir, "theirs.pem")
	gen := exec.Command("openssl", "genpkey", "-algorithm", "ED25519", "-aes-256-cbc", "-pass", "pass:interop-secret", "-out", theirs)
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("openssl genpkey: %v\n%s", err, out)
	}
	otherPEM, err := os.ReadFile(theirs)
	if err != nil {
		t.Fatalf("read theirs.pem: %v", err)
	}
	if _, err := DecryptPKCS8PrivateKeyPEM(otherPEM, "interop-secret"); err != nil {
		t.Fatalf("could not decrypt openssl key: %v", err)
	}
}

func TestEncryptedPKCS8RSARoundTrip(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := EncryptPKCS8PrivateKeyDER(priv, "passphrase")
	if err != nil {
		t.Fatalf("EncryptPKCS8PrivateKeyDER: %v", err)
	}
	decrypted, err := DecryptPKCS8PrivateKeyDER(der, "passphrase")
	if err != nil {
		t.Fatalf("DecryptPKCS8PrivateKeyDER: %v", err)
	}
	decryptedRSA, ok := decrypted.(*rsa.PrivateKey)
	if !ok || !decryptedRSA.Equal(priv) {
		t.Fatal("decrypted RSA key does not match original")
	}
	if _, err := EncryptPKCS8PrivateKeyDER(priv, ""); err == nil {
		t.Fatal("expected empty passphrase to fail")
	}
}
