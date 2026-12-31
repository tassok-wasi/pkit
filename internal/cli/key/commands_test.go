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

package key

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/crypto"
	"github.com/tassok-wasi/pkit/internal/service"
)

func keyTestContext() (context.Context, *bytes.Buffer) {
	var buf bytes.Buffer
	return ui.WithPrinter(testCtx, ui.New(&buf)), &buf
}

func TestImportCmd(t *testing.T) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	priv, _, err := crypto.GetED25519Key()
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := crypto.EncryptPKCS8PrivateKeyPEM(priv, "secret-pass")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(path, encrypted, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, buf := keyTestContext()
	if err := (&ImportCmd{Path: path, Name: "imported-" + suffix, Passphrase: "secret-pass"}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ImportCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Key imported")) {
		t.Fatalf("import output = %s", buf.String())
	}
	if err := (&ImportCmd{Path: path, Name: "wrong-" + suffix, Passphrase: "wrong"}).Run(ctx, testSvc); err == nil {
		t.Fatal("ImportCmd wrong passphrase error = nil")
	}
	if err := (&ImportCmd{Path: filepath.Join(dir, "missing.pem"), Name: "missing-" + suffix}).Run(ctx, testSvc); err == nil {
		t.Fatal("ImportCmd missing file error = nil")
	}
}

func TestStatusCmd(t *testing.T) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	detail, err := testSvc.GenerateKeyDetail(testCtx, service.GenerateKeyRequest{Name: "status-" + suffix, KeyType: "ed25519"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, buf := keyTestContext()
	if err := (&StatusCmd{ID: detail.ID, Status: "ARCHIVED"}).Run(ctx, testSvc); err != nil {
		t.Fatalf("StatusCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("ARCHIVED")) {
		t.Fatalf("status output = %s", buf.String())
	}
	if err := (&StatusCmd{ID: detail.ID, Status: "BOGUS"}).Run(ctx, testSvc); err == nil {
		t.Fatal("StatusCmd invalid status error = nil")
	}
	if err := (&StatusCmd{ID: "missing", Status: "ACTIVE"}).Run(ctx, testSvc); err == nil {
		t.Fatal("StatusCmd missing key error = nil")
	}
}

func TestBulkDeleteCmd(t *testing.T) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	var ids []string
	for i := 0; i < 2; i++ {
		detail, err := testSvc.GenerateKeyDetail(testCtx, service.GenerateKeyRequest{
			Name:    fmt.Sprintf("bulk-key-%s-%d", suffix, i),
			KeyType: "ed25519",
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, detail.ID)
	}
	ctx, buf := keyTestContext()
	if err := (&BulkDeleteCmd{IDs: ids}).Run(ctx, testSvc); err == nil {
		t.Fatal("BulkDeleteCmd without --yes error = nil")
	}
	if err := (&BulkDeleteCmd{IDs: append(ids, "missing"), Yes: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("BulkDeleteCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("Bulk complete")) {
		t.Fatalf("bulk delete output = %s", buf.String())
	}
}
