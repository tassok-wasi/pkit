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

package template

import (
	"bytes"
	"context"
	"os"
	"testing"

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
	db, err := testutil.InitializeTestDB("template-cli-test", store.Schema)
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

func TestTemplateCRUDCommands(t *testing.T) {
	ctx, buf := testContext()
	fields := templateFields{
		Name:          "cli-template",
		CertType:      "LEAF",
		ValidityHours: 24,
		DNS:           "a.example.com,b.example.com",
		Email:         "ops@example.com",
		IP:            "10.0.0.1",
		URI:           "https://a.example.com",
		KeyAlgorithm:  "ed25519",
		PathLength:    nil,
	}
	create := CreateCmd{templateFields: fields}
	if err := create.Run(ctx, testSvc); err != nil {
		t.Fatalf("CreateCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("created")) {
		t.Fatalf("create output = %s", buf.String())
	}

	items, err := testSvc.ListCertificateTemplateDetails(ctx)
	if err != nil || len(items) == 0 {
		t.Fatalf("ListCertificateTemplateDetails = %v, %v", items, err)
	}
	id := items[0].ID

	buf.Reset()
	if err := (&ListCmd{}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ListCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte(id)) {
		t.Fatalf("list output = %s", buf.String())
	}
	buf.Reset()
	if err := (&ListCmd{JSON: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("ListCmd JSON: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte(id)) {
		t.Fatalf("list JSON output = %s", buf.String())
	}

	buf.Reset()
	if err := (&GetCmd{ID: id}).Run(ctx, testSvc); err != nil {
		t.Fatalf("GetCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("cli-template")) {
		t.Fatalf("get output = %s", buf.String())
	}
	buf.Reset()
	if err := (&GetCmd{ID: id, JSON: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("GetCmd JSON: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("cli-template")) {
		t.Fatalf("get JSON output = %s", buf.String())
	}
	if err := (&GetCmd{ID: "missing"}).Run(ctx, testSvc); err == nil {
		t.Fatal("GetCmd missing ID error = nil")
	}

	fields.Name = "cli-template-updated"
	update := UpdateCmd{ID: id, templateFields: fields}
	if err := update.Run(ctx, testSvc); err != nil {
		t.Fatalf("UpdateCmd: %v", err)
	}

	buf.Reset()
	if err := (&DeleteCmd{ID: id}).Run(ctx, testSvc); err == nil {
		t.Fatal("DeleteCmd without --yes error = nil")
	}
	if err := (&DeleteCmd{ID: id, Yes: true}).Run(ctx, testSvc); err != nil {
		t.Fatalf("DeleteCmd: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("deleted")) {
		t.Fatalf("delete output = %s", buf.String())
	}
}

func TestBulkDeleteCmd(t *testing.T) {
	ctx, buf := testContext()
	var ids []string
	for _, name := range []string{"bulk-one", "bulk-two"} {
		item, err := testSvc.CreateCertificateTemplateDetail(ctx, service.CertificateTemplateRequest{
			Name:          name,
			CertType:      "LEAF",
			ValidityHours: 24,
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, item.ID)
	}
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
