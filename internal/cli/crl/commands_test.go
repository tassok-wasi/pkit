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

package crl

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/service"
)

func crlTestContext() (context.Context, *bytes.Buffer) {
	var buf bytes.Buffer
	return ui.WithPrinter(testCtx, ui.New(&buf)), &buf
}

func issueCRLTestRoot(t *testing.T, suffix string) service.CertificateDetail {
	t.Helper()
	root, err := testSvc.IssueCertificateDetail(testCtx, service.IssueRequest{
		Type:      pki.TypeRootCA,
		Subject:   pkix.Name{CommonName: "CRL Cmd Root " + suffix},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(720 * time.Hour),
		KeyType:   "ed25519",
		KeyUsages: []string{"cert-sign", "crl-sign"},
	})
	if err != nil {
		t.Fatalf("issue root: %v", err)
	}
	return root
}

func TestDeleteAndBulkDeleteCmds(t *testing.T) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueCRLTestRoot(t, suffix)
	crl1, err := testSvc.GenerateCRL(testCtx, service.GenerateCRLRequest{IssuerID: root.ID, TTL: "24h"})
	if err != nil {
		t.Fatal(err)
	}
	crl2, err := testSvc.GenerateCRL(testCtx, service.GenerateCRLRequest{IssuerID: root.ID, TTL: "24h"})
	if err != nil {
		t.Fatal(err)
	}

	ctx, buf := crlTestContext()
	if err := (&DeleteCmd{ID: crl1.ID}).Run(ctx, testSvc); err == nil {
		t.Fatal("DeleteCmd without --yes error = nil")
	}
	if err := (&DeleteCmd{ID: crl1.ID, Yes: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("DeleteCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("deleted")) {
		t.Fatalf("delete output = %s", buf.String())
	}
	if err := (&DeleteCmd{ID: "missing", Yes: true}).Run(ctx, testSvc); err == nil {
		t.Fatal("DeleteCmd missing error = nil")
	}

	buf.Reset()
	if err := (&BulkDeleteCmd{IDs: []string{crl2.ID, "missing"}}).Run(ctx, testSvc); err == nil {
		t.Fatal("BulkDeleteCmd without --yes error = nil")
	}
	if err := (&BulkDeleteCmd{IDs: []string{crl2.ID, "missing"}, Yes: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("BulkDeleteCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Bulk complete")) {
		t.Fatalf("bulk delete output = %s", buf.String())
	}
}

func TestExpiredAndRegenerateExpiredCmds(t *testing.T) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueCRLTestRoot(t, suffix)
	crl, err := testSvc.GenerateCRL(testCtx, service.GenerateCRLRequest{IssuerID: root.ID, TTL: "24h"})
	if err != nil {
		t.Fatal(err)
	}

	ctx, buf := crlTestContext()
	if err := (&ExpiredCmd{}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ExpiredCmd: %v", err)
	}
	if err := (&ExpiredCmd{JSON: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ExpiredCmd JSON: %v", err)
	}

	if _, err := testDB.ExecContext(testCtx, `UPDATE crls SET this_update = ?, next_update = ? WHERE id = ?`,
		time.Now().UTC().Add(-2*time.Hour).Format("2006-01-02 15:04:05"),
		time.Now().UTC().Add(-time.Hour).Format("2006-01-02 15:04:05"),
		crl.ID); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := (&ExpiredCmd{}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ExpiredCmd with expired CRL: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte(crl.ID)) {
		t.Fatalf("expired output missing CRL: %s", buf.String())
	}
	buf.Reset()
	if err := (&RegenerateExpiredCmd{}).Run(ctx, testSvc); err != nil {
		t.Fatalf("RegenerateExpiredCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("CRL refresh complete")) {
		t.Fatalf("regenerate output = %s", buf.String())
	}
}

func TestImportCmd(t *testing.T) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueCRLTestRoot(t, suffix)
	crl, err := testSvc.GenerateCRL(testCtx, service.GenerateCRLRequest{IssuerID: root.ID, TTL: "24h"})
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := testSvc.RenderCRL(testCtx, service.ExportRequest{ID: crl.ID, Format: "pem"})
	if err != nil {
		t.Fatal(err)
	}
	if err := testSvc.DeleteCRL(testCtx, crl.ID); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "import.crl")
	if err := os.WriteFile(path, artifact.Content, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, buf := crlTestContext()
	if err := (&ImportCmd{Path: path, IssuerID: root.ID}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ImportCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("CRL imported")) {
		t.Fatalf("import output = %s", buf.String())
	}
	if err := (&ImportCmd{Path: filepath.Join(t.TempDir(), "missing.crl"), IssuerID: root.ID}).Run(ctx, testSvc); err == nil {
		t.Fatal("ImportCmd missing file error = nil")
	}
	bad := filepath.Join(t.TempDir(), "bad.crl")
	if err := os.WriteFile(bad, []byte("not a crl"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (&ImportCmd{Path: bad, IssuerID: root.ID}).Run(ctx, testSvc); err == nil {
		t.Fatal("ImportCmd invalid CRL error = nil")
	}
}
