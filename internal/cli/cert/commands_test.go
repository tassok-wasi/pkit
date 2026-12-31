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

package cert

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

func certTestContext() (context.Context, *bytes.Buffer) {
	var buf bytes.Buffer
	return ui.WithPrinter(testCtx, ui.New(&buf)), &buf
}

func issueCertTestRoot(t *testing.T, suffix string) service.CertificateDetail {
	t.Helper()
	root, err := testSvc.IssueCertificateDetail(testCtx, service.IssueRequest{
		Type:      pki.TypeRootCA,
		Subject:   pkix.Name{CommonName: "Cert Cmd Root " + suffix},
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

func issueCertTestLeaf(t *testing.T, root service.CertificateDetail, suffix string, ttl time.Duration) service.CertificateDetail {
	t.Helper()
	leaf, err := testSvc.IssueCertificateDetail(testCtx, service.IssueRequest{
		Type:      pki.TypeLeaf,
		Subject:   pkix.Name{CommonName: "cert-leaf-" + suffix},
		IssuerID:  root.ID,
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(ttl),
		KeyType:   "ed25519",
	})
	if err != nil {
		t.Fatalf("issue leaf: %v", err)
	}
	return leaf
}

func TestBulkCommands(t *testing.T) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueCertTestRoot(t, suffix)
	leaf1 := issueCertTestLeaf(t, root, suffix+"-1", 24*time.Hour)
	leaf2 := issueCertTestLeaf(t, root, suffix+"-2", 24*time.Hour)
	ctx, buf := certTestContext()

	if err := (&BulkRevokeCmd{IDs: []string{leaf1.ID}, Reason: "key-compromise"}).Run(ctx, testSvc); err == nil {
		t.Fatal("BulkRevokeCmd without --yes error = nil")
	}
	if err := (&BulkRevokeCmd{IDs: []string{leaf1.ID}, Reason: "key-compromise", Yes: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("BulkRevokeCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Bulk complete")) {
		t.Fatalf("bulk revoke output = %s", buf.String())
	}
	if err := (&BulkRevokeCmd{IDs: []string{leaf2.ID}, Reason: "key-compromise", InvalidityDate: "bad", Yes: true}).Run(ctx, testSvc); err == nil {
		t.Fatal("invalid invalidity date error = nil")
	}

	buf.Reset()
	if err := (&BulkRenewCmd{IDs: []string{leaf2.ID}}).Run(ctx, testSvc); err != nil {
		t.Fatalf("BulkRenewCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Bulk complete")) {
		t.Fatalf("bulk renew output = %s", buf.String())
	}

	buf.Reset()
	if err := (&BulkDeleteCmd{IDs: []string{leaf1.ID}}).Run(ctx, testSvc); err == nil {
		t.Fatal("BulkDeleteCmd without --yes error = nil")
	}
	if err := (&BulkDeleteCmd{IDs: []string{leaf1.ID}, Yes: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("BulkDeleteCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Bulk complete")) {
		t.Fatalf("bulk delete output = %s", buf.String())
	}
}

func TestRenewAndRenewExpiringCmds(t *testing.T) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueCertTestRoot(t, suffix)
	leaf := issueCertTestLeaf(t, root, suffix, 24*time.Hour)
	ctx, buf := certTestContext()

	if err := (&RenewCmd{ID: leaf.ID, TTL: "48h"}).Run(ctx, testSvc); err != nil {
		t.Fatalf("RenewCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Certificate renewed")) {
		t.Fatalf("renew output = %s", buf.String())
	}
	if err := (&RenewCmd{ID: "missing"}).Run(ctx, testSvc); err == nil {
		t.Fatal("RenewCmd missing error = nil")
	}

	buf.Reset()
	if err := (&RenewExpiringCmd{WithinDays: 30}).Run(ctx, testSvc); err != nil {
		t.Fatalf("RenewExpiringCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Bulk renewal complete")) {
		t.Fatalf("renew expiring output = %s", buf.String())
	}
}

func TestExpiringCmd(t *testing.T) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueCertTestRoot(t, suffix)
	leaf := issueCertTestLeaf(t, root, suffix, 24*time.Hour)
	ctx, buf := certTestContext()

	if err := (&ExpiringCmd{Within: "bad"}).Run(ctx, testSvc); err == nil {
		t.Fatal("invalid within error = nil")
	}
	if err := (&ExpiringCmd{Within: "720h"}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ExpiringCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte(leaf.ID)) {
		t.Fatalf("expiring output missing leaf: %s", buf.String())
	}
	buf.Reset()
	if err := (&ExpiringCmd{Within: "720h", JSON: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ExpiringCmd JSON: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte(leaf.ID)) {
		t.Fatalf("expiring JSON missing leaf: %s", buf.String())
	}
}

func TestImportAndBundleCmds(t *testing.T) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	root := issueCertTestRoot(t, suffix)
	leaf := issueCertTestLeaf(t, root, suffix, 24*time.Hour)
	artifact, err := testSvc.RenderCertificate(testCtx, service.ExportRequest{ID: leaf.ID, Format: "pem"})
	if err != nil {
		t.Fatal(err)
	}
	if err := testSvc.DeleteCertificate(testCtx, leaf.ID); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "leaf.pem")
	if err := os.WriteFile(certPath, artifact.Content, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, buf := certTestContext()
	if err := (&ImportCmd{Path: certPath, IssuerID: root.ID}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ImportCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Certificate imported")) {
		t.Fatalf("import output = %s", buf.String())
	}
	if err := (&ImportCmd{Path: filepath.Join(dir, "missing.pem")}).Run(ctx, testSvc); err == nil {
		t.Fatal("ImportCmd missing file error = nil")
	}

	buf.Reset()
	if err := (&ImportBundleCmd{Path: certPath, IssuerID: root.ID}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ImportBundleCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Certificate bundle imported")) {
		t.Fatalf("bundle import output = %s", buf.String())
	}
	if err := (&ImportBundleCmd{Path: filepath.Join(dir, "missing.pem")}).Run(ctx, testSvc); err == nil {
		t.Fatal("ImportBundleCmd missing file error = nil")
	}

	buf.Reset()
	if err := (&ExportTrustCmd{Path: dir, Format: "pem"}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ExportTrustCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Trust bundle written")) {
		t.Fatalf("trust export output = %s", buf.String())
	}
	if err := (&ExportTrustCmd{Path: dir, Format: "pkcs7", RootsOnly: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ExportTrustCmd pkcs7: %v", err)
	}
}

func TestCrossSignCmd(t *testing.T) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	rootA := issueCertTestRoot(t, suffix+"-a")
	rootB := issueCertTestRoot(t, suffix+"-b")
	ctx, buf := certTestContext()
	if err := (&CrossSignCmd{ID: rootA.ID, IssuerID: rootB.ID, TTL: "48h"}).Run(ctx, testSvc); err != nil {
		t.Fatalf("CrossSignCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Cross-signed certificate created")) {
		t.Fatalf("cross-sign output = %s", buf.String())
	}
	if err := (&CrossSignCmd{ID: "missing", IssuerID: rootB.ID}).Run(ctx, testSvc); err == nil {
		t.Fatal("CrossSignCmd missing error = nil")
	}
}
