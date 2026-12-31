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

package csr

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
	"github.com/tassok-wasi/pkit/internal/service"
)

func csrTestContext() (context.Context, *bytes.Buffer) {
	var buf bytes.Buffer
	return ui.WithPrinter(testCtx, ui.New(&buf)), &buf
}

func TestImportCmd(t *testing.T) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	detail, err := testSvc.GenerateCSRDetail(testCtx, service.GenerateCSRRequest{
		Subject: pkix.Name{CommonName: "import-csr-" + suffix},
		KeyType: "ed25519",
	})
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := testSvc.RenderCSR(testCtx, service.ExportRequest{ID: detail.ID, Format: "pem"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "import.csr")
	if err := os.WriteFile(path, artifact.Content, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, buf := csrTestContext()
	if err := (&ImportCmd{Path: path}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ImportCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("CSR imported")) {
		t.Fatalf("import output = %s", buf.String())
	}
	if err := (&ImportCmd{Path: filepath.Join(t.TempDir(), "missing.csr")}).Run(ctx, testSvc); err == nil {
		t.Fatal("ImportCmd missing file error = nil")
	}
	bad := filepath.Join(t.TempDir(), "bad.csr")
	if err := os.WriteFile(bad, []byte("not a csr"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (&ImportCmd{Path: bad}).Run(ctx, testSvc); err == nil {
		t.Fatal("ImportCmd invalid CSR error = nil")
	}
}

func TestRejectAndBulkRejectCmds(t *testing.T) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	var ids []string
	for i := 0; i < 2; i++ {
		detail, err := testSvc.GenerateCSRDetail(testCtx, service.GenerateCSRRequest{
			Subject: pkix.Name{CommonName: fmt.Sprintf("reject-csr-%s-%d", suffix, i)},
			KeyType: "ed25519",
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, detail.ID)
	}

	ctx, buf := csrTestContext()
	if err := (&RejectCmd{ID: ids[0], Reason: "duplicate"}).Run(ctx, testSvc); err == nil {
		t.Fatal("RejectCmd without --yes error = nil")
	}
	if err := (&RejectCmd{ID: ids[0], Reason: "duplicate", Yes: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("RejectCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("rejected")) {
		t.Fatalf("reject output = %s", buf.String())
	}
	if err := (&RejectCmd{ID: ids[0], Reason: "again", Yes: true}).Run(ctx, testSvc); err == nil {
		t.Fatal("rejecting already rejected CSR error = nil")
	}

	buf.Reset()
	if err := (&BulkRejectCmd{IDs: []string{ids[1]}, Reason: "bulk"}).Run(ctx, testSvc); err == nil {
		t.Fatal("BulkRejectCmd without --yes error = nil")
	}
	if err := (&BulkRejectCmd{IDs: []string{ids[1], "missing"}, Reason: "bulk", Yes: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("BulkRejectCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Bulk complete")) {
		t.Fatalf("bulk reject output = %s", buf.String())
	}
}
