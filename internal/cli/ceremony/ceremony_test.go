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

package ceremony

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"crypto/x509/pkix"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/crypto"
	"github.com/tassok-wasi/pkit/internal/service"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/testutil"
)

var testSvc *service.Service

func TestMain(m *testing.M) {
	dek, err := crypto.GenerateDEK()
	if err != nil {
		panic(err)
	}
	if err := crypto.SetActiveDEK(dek); err != nil {
		panic(err)
	}
	db, err := testutil.InitializeTestDB("ceremony-cli-test", store.Schema)
	if err != nil {
		panic(err)
	}
	testSvc = service.New(db, sqlc.New(db))
	code := m.Run()
	_ = db.Close()
	os.Exit(code)
}

func testContext() (context.Context, *bytes.Buffer) {
	var buf bytes.Buffer
	return ui.WithPrinter(context.Background(), ui.New(&buf)), &buf
}

func TestRequestSignAccept(t *testing.T) {
	ctx, buf := testContext()
	dir := t.TempDir()

	nb, na, err := service.ValidityFromTTL("8760h")
	if err != nil {
		t.Fatal(err)
	}
	root, err := testSvc.IssueCertificateDetail(ctx, service.IssueRequest{
		Type:      "CA",
		Subject:   pkix.Name{CommonName: "Ceremony Root"},
		NotBefore: nb,
		NotAfter:  na,
		KeyType:   "ed25519",
	})
	if err != nil {
		t.Fatalf("issue root: %v", err)
	}

	csrPath := filepath.Join(dir, "request.csr")
	req := RequestCmd{
		CommonName:     "offline.example.com",
		DNSNames:       []string{"offline.example.com"},
		EmailAddresses: []string{"ops@example.com"},
		IPAddresses:    []string{"10.0.0.5"},
		URIs:           []string{"https://offline.example.com"},
		KeyType:        "ed25519",
		Out:            csrPath,
	}
	if err := req.Run(ctx, testSvc); err != nil {
		t.Fatalf("RequestCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Ceremony CSR created")) {
		t.Fatalf("request output = %s", buf.String())
	}
	if _, err := os.Stat(csrPath); err != nil {
		t.Fatalf("CSR file missing: %v", err)
	}

	certPath := filepath.Join(dir, "issued.pem")
	sign := SignCmd{
		CSRPath:  csrPath,
		IssuerID: root.ID,
		TTL:      "24h",
		Out:      certPath,
	}
	if err := sign.Run(ctx, testSvc); err != nil {
		t.Fatalf("SignCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Certificate issued")) {
		t.Fatalf("sign output = %s", buf.String())
	}
	if _, err := os.Stat(certPath); err != nil {
		t.Fatalf("certificate file missing: %v", err)
	}

	buf.Reset()
	accept := AcceptCmd{Path: certPath, IssuerID: root.ID}
	if err := accept.Run(ctx, testSvc); err != nil {
		t.Fatalf("AcceptCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Certificate bundle accepted")) {
		t.Fatalf("accept output = %s", buf.String())
	}
}

func TestCeremonyErrors(t *testing.T) {
	ctx, _ := testContext()
	dir := t.TempDir()

	if err := (&RequestCmd{CommonName: "bad", IPAddresses: []string{"not-an-ip"}}).Run(ctx, testSvc); err == nil {
		t.Fatal("invalid IP error = nil")
	}
	if err := (&RequestCmd{CommonName: "bad", URIs: []string{"not-a-url"}}).Run(ctx, testSvc); err == nil {
		t.Fatal("invalid URI error = nil")
	}
	if err := (&SignCmd{CSRPath: filepath.Join(dir, "missing.csr"), IssuerID: "x"}).Run(ctx, testSvc); err == nil {
		t.Fatal("missing CSR file error = nil")
	}
	if err := (&AcceptCmd{Path: filepath.Join(dir, "missing.pem")}).Run(ctx, testSvc); err == nil {
		t.Fatal("missing certificate file error = nil")
	}
	if err := (&SignCmd{CSRPath: writeFile(t, dir, "bad.csr", "not a csr"), IssuerID: "x"}).Run(ctx, testSvc); err == nil {
		t.Fatal("invalid CSR error = nil")
	}
}

func TestRequestWithExistingKeyAndTemplateSign(t *testing.T) {
	ctx, _ := testContext()
	dir := t.TempDir()
	key, err := testSvc.GenerateKeyDetail(ctx, service.GenerateKeyRequest{Name: "ceremony-key", KeyType: "ed25519"})
	if err != nil {
		t.Fatal(err)
	}
	csrPath := filepath.Join(dir, "existing.csr")
	if err := (&RequestCmd{CommonName: "existing.example.com", KeyID: key.ID, Out: csrPath}).Run(ctx, testSvc); err != nil {
		t.Fatalf("RequestCmd existing key: %v", err)
	}

	nb, na, err := service.ValidityFromTTL("8760h")
	if err != nil {
		t.Fatal(err)
	}
	root, err := testSvc.IssueCertificateDetail(ctx, service.IssueRequest{
		Type:      "CA",
		Subject:   pkix.Name{CommonName: "Template Root"},
		NotBefore: nb,
		NotAfter:  na,
		KeyType:   "ed25519",
	})
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := testSvc.CreateCertificateTemplateDetail(ctx, service.CertificateTemplateRequest{
		Name:          "ceremony-leaf",
		CertType:      "LEAF",
		ValidityHours: 24,
	})
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "templated.pem")
	if err := (&SignCmd{CSRPath: csrPath, IssuerID: root.ID, TemplateID: tpl.ID, Out: certPath}).Run(ctx, testSvc); err != nil {
		t.Fatalf("SignCmd with template: %v", err)
	}
	if err := (&SignCmd{CSRPath: csrPath, IssuerID: root.ID, TTL: "bogus"}).Run(ctx, testSvc); err == nil {
		t.Fatal("invalid TTL error = nil")
	}
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
