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

package service

import (
	"context"
	"crypto/x509/pkix"
	"fmt"
	"testing"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/testutil"
)

func TestQueryListsFiltersSortingAndPagination(t *testing.T) {
	db, err := testutil.InitializeTestDB(fmt.Sprintf("query-list-test-%d", time.Now().UnixNano()), store.Schema)
	if err != nil {
		t.Fatalf("InitializeTestDB: %v", err)
	}
	defer db.Close()
	svc := New(db, sqlc.New(db))
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	// Keys: sorting + pagination + total.
	for _, name := range []string{"zeta-" + suffix, "alpha-" + suffix, "middle-" + suffix} {
		if _, err := svc.GenerateKey(ctx, GenerateKeyRequest{KeyType: "ed25519", Name: name}); err != nil {
			t.Fatalf("GenerateKey %s: %v", name, err)
		}
	}
	keyPage, err := svc.QueryKeys(ctx, ListKeysRequest{Limit: 2, Offset: 0, SortBy: "name", SortDir: "asc"})
	if err != nil {
		t.Fatalf("QueryKeys: %v", err)
	}
	if keyPage.Total != 3 || len(keyPage.Items) != 2 || keyPage.Items[0].Name != "alpha-"+suffix || keyPage.Items[1].Name != "middle-"+suffix {
		t.Fatalf("key page = %+v", keyPage)
	}
	keyPage2, err := svc.QueryKeys(ctx, ListKeysRequest{Limit: 2, Offset: 2, SortBy: "name", SortDir: "asc"})
	if err != nil || len(keyPage2.Items) != 1 || keyPage2.Items[0].Name != "zeta-"+suffix {
		t.Fatalf("key page offset = %+v, err=%v", keyPage2, err)
	}
	if _, err := svc.QueryKeys(ctx, ListKeysRequest{SortBy: "nope"}); !pkgerr.IsKind(err, pkgerr.KindValidation) {
		t.Fatalf("QueryKeys invalid sort kind error = %v", err)
	}

	// Certificates: issuer/algorithm/expiry filters, sorting, pagination, total.
	rootKey, err := svc.GenerateKey(ctx, GenerateKeyRequest{KeyType: "ed25519", Name: "root-key-" + suffix})
	if err != nil {
		t.Fatalf("GenerateKey root: %v", err)
	}
	root, err := svc.IssueCertificate(ctx, IssueRequest{
		Type:      pki.TypeRootCA,
		Subject:   pkix.Name{CommonName: "Query Root " + suffix},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(168 * time.Hour),
		KeyID:     rootKey.ID,
		KeyUsages: []string{"cert-sign", "crl-sign"},
	})
	if err != nil {
		t.Fatalf("IssueCertificate root: %v", err)
	}
	for _, tc := range []struct {
		cn  string
		alg string
		ttl string
	}{
		{"b-" + suffix + ".example.test", "ed25519", "2h"},
		{"a-" + suffix + ".example.test", "ecdsa-256", "48h"},
	} {
		notBefore, notAfter, err := ValidityFromTTL(tc.ttl)
		if err != nil {
			t.Fatalf("ValidityFromTTL %s: %v", tc.ttl, err)
		}
		if _, err := svc.IssueCertificate(ctx, IssueRequest{
			Type:         pki.TypeLeaf,
			Subject:      pkix.Name{CommonName: tc.cn},
			NotBefore:    notBefore,
			NotAfter:     notAfter,
			KeyType:      tc.alg,
			IssuerID:     root.ID,
			KeyUsages:    []string{"digital-signature"},
			ExtKeyUsages: []string{"server-auth"},
		}); err != nil {
			t.Fatalf("IssueCertificate leaf %s: %v", tc.cn, err)
		}
	}

	certPage, err := svc.QueryCertificates(ctx, ListCertificatesRequest{
		IssuerID: root.ID,
		SortBy:   "common_name",
		SortDir:  "asc",
		Limit:    1,
	})
	if err != nil {
		t.Fatalf("QueryCertificates: %v", err)
	}
	if certPage.Total != 2 || len(certPage.Items) != 1 || certPage.Items[0].CommonName != "a-"+suffix+".example.test" {
		t.Fatalf("cert page = %+v", certPage)
	}
	algPage, err := svc.QueryCertificates(ctx, ListCertificatesRequest{
		IssuerID:  root.ID,
		Algorithm: "ecdsa-256",
	})
	if err != nil || algPage.Total != 1 || algPage.Items[0].KeyAlgorithm != "ECDSA" {
		t.Fatalf("cert algorithm filter = %+v, err=%v", algPage, err)
	}
	expiringPage, err := svc.QueryCertificates(ctx, ListCertificatesRequest{
		IssuerID:      root.ID,
		ExpiresBefore: time.Now().Add(24 * time.Hour),
	})
	if err != nil || expiringPage.Total != 1 || expiringPage.Items[0].CommonName != "b-"+suffix+".example.test" {
		t.Fatalf("cert expiry filter = %+v, err=%v", expiringPage, err)
	}

	// CSRs: sorting + pagination + total.
	for _, cn := range []string{"csr-b-" + suffix, "csr-a-" + suffix} {
		if _, err := svc.GenerateCSR(ctx, GenerateCSRRequest{
			Subject: pkix.Name{CommonName: cn},
			KeyType: "ed25519",
		}); err != nil {
			t.Fatalf("GenerateCSR %s: %v", cn, err)
		}
	}
	csrPage, err := svc.QueryCSRs(ctx, ListCSRsRequest{Search: suffix, SortBy: "common_name", SortDir: "desc", Limit: 1})
	if err != nil {
		t.Fatalf("QueryCSRs: %v", err)
	}
	if csrPage.Total != 2 || len(csrPage.Items) != 1 || csrPage.Items[0].CommonName != "csr-b-"+suffix {
		t.Fatalf("csr page = %+v", csrPage)
	}

	// CRLs: sorting + entry counts + total.
	crl1, err := svc.GenerateCRL(ctx, GenerateCRLRequest{IssuerID: root.ID, TTL: "24h"})
	if err != nil {
		t.Fatalf("GenerateCRL 1: %v", err)
	}
	// Revoke one leaf so the next CRL has an entry.
	if err := svc.RevokeCertificate(ctx, certPage.Items[0].ID, "key-compromise"); err != nil {
		t.Fatalf("RevokeCertificate: %v", err)
	}
	if _, err := svc.GenerateCRL(ctx, GenerateCRLRequest{IssuerID: root.ID, TTL: "48h"}); err != nil {
		t.Fatalf("GenerateCRL 2: %v", err)
	}
	crlPage, err := svc.QueryCRLs(ctx, ListCRLsRequest{IssuerID: root.ID, SortBy: "crl_number", SortDir: "desc", Limit: 1})
	if err != nil {
		t.Fatalf("QueryCRLs: %v", err)
	}
	if crlPage.Total != 2 || len(crlPage.Items) != 1 || crlPage.Items[0].CRLNumber != 2 || crlPage.Items[0].EntryCount != 1 {
		t.Fatalf("crl page = %+v", crlPage)
	}
	if crl1.ID == "" {
		t.Fatal("expected first CRL ID")
	}
}
