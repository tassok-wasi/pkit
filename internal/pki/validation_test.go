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

package pki

import (
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestValidateCertificate(t *testing.T) {
	now := time.Now()
	valid := &x509.Certificate{
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(90 * 24 * time.Hour),
		SignatureAlgorithm: x509.SHA256WithRSA,
		PublicKey:          testRSAPublicKey(2048),
		IsCA:               true,
	}
	res := ValidateCertificate(valid)
	if len(res.Issues) != 0 {
		t.Fatalf("valid certificate issues = %v, want none", res.Issues)
	}

	expired := *valid
	expired.NotAfter = now.Add(-time.Hour)
	res = ValidateCertificate(&expired)
	if !hasIssue(res.Issues, "Expired") {
		t.Fatalf("expired certificate issues = %v, want expiry issue", res.Issues)
	}

	future := *valid
	future.NotBefore = now.Add(time.Hour)
	res = ValidateCertificate(&future)
	if !hasIssue(res.Issues, "Not active yet") {
		t.Fatalf("future certificate issues = %v, want not-active issue", res.Issues)
	}

	soon := *valid
	soon.NotAfter = now.Add(10 * 24 * time.Hour)
	res = ValidateCertificate(&soon)
	if !hasIssue(res.Warnings, "expires soon") {
		t.Fatalf("soon-expiring warnings = %v, want expiry warning", res.Warnings)
	}

	weak := *valid
	weak.SignatureAlgorithm = x509.SHA1WithRSA
	weak.PublicKey = testRSAPublicKey(1024)
	res = ValidateCertificate(&weak)
	if !hasIssue(res.Issues, "Insecure signature") || !hasIssue(res.Issues, "Weak RSA") {
		t.Fatalf("weak certificate issues = %v, want insecure and weak key issues", res.Issues)
	}

	leaf := *valid
	leaf.IsCA = false
	res = ValidateCertificate(&leaf)
	if !hasIssue(res.Warnings, "lacks SANs") {
		t.Fatalf("leaf warnings = %v, want SAN warning", res.Warnings)
	}
}

func TestValidateCRL(t *testing.T) {
	now := time.Now()
	valid := &x509.RevocationList{
		ThisUpdate:         now.Add(-time.Hour),
		NextUpdate:         now.Add(48 * time.Hour),
		SignatureAlgorithm: x509.SHA256WithRSA,
		Number:             big.NewInt(1),
	}
	res := ValidateCRL(valid)
	if len(res.Issues) != 0 || len(res.Warnings) != 0 {
		t.Fatalf("valid CRL result = %+v, want clean", res)
	}

	future := *valid
	future.ThisUpdate = now.Add(time.Hour)
	res = ValidateCRL(&future)
	if !hasIssue(res.Issues, "future") {
		t.Fatalf("future CRL issues = %v, want future issue", res.Issues)
	}

	expired := *valid
	expired.NextUpdate = now.Add(-time.Hour)
	res = ValidateCRL(&expired)
	if !hasIssue(res.Issues, "expired") {
		t.Fatalf("expired CRL issues = %v, want expiry issue", res.Issues)
	}

	soon := *valid
	soon.NextUpdate = now.Add(2 * time.Hour)
	res = ValidateCRL(&soon)
	if !hasIssue(res.Warnings, "expires soon") {
		t.Fatalf("soon CRL warnings = %v, want expiry warning", res.Warnings)
	}

	noNext := *valid
	noNext.NextUpdate = time.Time{}
	noNext.Number = nil
	noNext.SignatureAlgorithm = x509.MD5WithRSA
	res = ValidateCRL(&noNext)
	if !hasIssue(res.Warnings, "NextUpdate") || !hasIssue(res.Warnings, "cRLNumber") || !hasIssue(res.Issues, "Insecure") {
		t.Fatalf("unbounded CRL result = %+v, want warnings and insecure issue", res)
	}
}

func TestValidateCSR(t *testing.T) {
	valid := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: "leaf.example.com"},
		SignatureAlgorithm: x509.SHA256WithRSA,
		PublicKey:          testRSAPublicKey(2048),
		DNSNames:           []string{"leaf.example.com"},
	}
	res := ValidateCSR(valid)
	if len(res.Issues) != 0 || len(res.Warnings) != 0 {
		t.Fatalf("valid CSR result = %+v, want clean", res)
	}

	invalid := &x509.CertificateRequest{
		SignatureAlgorithm: x509.SHA1WithRSA,
		PublicKey:          testRSAPublicKey(1024),
	}
	res = ValidateCSR(invalid)
	if !hasIssue(res.Issues, "Common Name") || !hasIssue(res.Issues, "Insecure") || !hasIssue(res.Issues, "Weak RSA") {
		t.Fatalf("invalid CSR issues = %v", res.Issues)
	}
	if !hasIssue(res.Warnings, "SANs") {
		t.Fatalf("invalid CSR warnings = %v, want SAN warning", res.Warnings)
	}
}

func TestValidatePolicyOIDs(t *testing.T) {
	oids, err := ValidatePolicyOIDs([]string{"1.2.3", " 1.2.3 ", "2.999.1", ""})
	if err != nil {
		t.Fatalf("ValidatePolicyOIDs: %v", err)
	}
	if len(oids) != 2 || oids[0].String() != "1.2.3" || oids[1].String() != "2.999.1" {
		t.Fatalf("oids = %v, want deduplicated [1.2.3 2.999.1]", oids)
	}
	for _, bad := range []string{"1", "3.1", "1.40", "-1.2", "1.2.x", "1.2.9999999999"} {
		if _, err := ValidatePolicyOIDs([]string{bad}); err == nil {
			t.Errorf("ValidatePolicyOIDs(%q) error = nil, want error", bad)
		}
	}
}

func TestValidateNameConstraints(t *testing.T) {
	if err := ValidateNameConstraints(nil); err != nil {
		t.Fatalf("nil constraints: %v", err)
	}
	if err := ValidateNameConstraints(&NameConstraints{}); err != nil {
		t.Fatalf("empty constraints: %v", err)
	}
	if err := ValidateNameConstraints(&NameConstraints{
		PermittedDNSDomains: []string{"example.com"},
		PermittedIPRanges:   []string{"10.0.0.0/8", "192.168.1.1"},
	}); err != nil {
		t.Fatalf("valid constraints: %v", err)
	}
	invalid := []*NameConstraints{
		{PermittedDNSDomains: []string{" "}},
		{ExcludedEmailAddresses: []string{""}},
		{PermittedIPRanges: []string{"not-an-ip"}},
		{ExcludedIPRanges: []string{"10.0.0.0/99"}},
		{PermittedIPRanges: []string{""}},
	}
	for i, nc := range invalid {
		if err := ValidateNameConstraints(nc); err == nil {
			t.Errorf("case %d: error = nil, want error", i)
		}
	}
}

func TestValidateURLs(t *testing.T) {
	got, err := ValidateURLs("CDP", []string{" https://example.com/crl ", "", "http://ca.example.com/crl"})
	if err != nil {
		t.Fatalf("ValidateURLs: %v", err)
	}
	if len(got) != 2 || got[0] != "https://example.com/crl" {
		t.Fatalf("urls = %v", got)
	}
	for _, bad := range []string{"ftp://example.com/x", "/relative", "https://", "not a url"} {
		if _, err := ValidateURLs("CDP", []string{bad}); err == nil {
			t.Errorf("ValidateURLs(%q) error = nil, want error", bad)
		}
	}
}

func TestIPConstraintContainment(t *testing.T) {
	mustNet := func(s string) *net.IPNet {
		t.Helper()
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if !ipNetContainsNet(mustNet("10.0.0.0/8"), mustNet("10.1.0.0/16")) {
		t.Fatal("expected /8 to contain /16")
	}
	if ipNetContainsNet(mustNet("10.0.0.0/8"), mustNet("10.0.0.0/4")) {
		t.Fatal("expected /8 not to contain broader /4")
	}
	if ipNetContainsNet(mustNet("10.0.0.0/8"), mustNet("11.0.0.0/16")) {
		t.Fatal("expected disjoint networks not to contain each other")
	}
	if ipNetContainsNet(mustNet("10.0.0.0/8"), mustNet("::/0")) {
		t.Fatal("expected IPv4 and IPv6 networks not to contain each other")
	}
	if !ipNetsOverlap(mustNet("10.0.0.0/8"), mustNet("10.1.0.0/16")) {
		t.Fatal("expected nested networks to overlap")
	}
	if ipNetsOverlap(mustNet("10.0.0.0/8"), mustNet("192.168.0.0/16")) {
		t.Fatal("expected disjoint networks not to overlap")
	}
	if ipNetContainsNet(nil, mustNet("10.0.0.0/8")) || ipNetsOverlap(nil, mustNet("10.0.0.0/8")) {
		t.Fatal("nil networks must not match")
	}
}

func TestNameConstraintsNestingAndEnforcement(t *testing.T) {
	rootKP := mustGenerateKeyPair(t, ECDSA_P256)
	root, err := IssueCertificate(CertOptions{
		Type:       TypeRootCA,
		Subject:    pkix.Name{CommonName: "Constrained Root"},
		TTLInHours: 8760,
		KeyPair:    rootKP,
		NameConstraints: &NameConstraints{
			PermittedDNSDomains:     []string{"example.com"},
			ExcludedDNSDomains:      []string{"bad.example.com"},
			PermittedIPRanges:       []string{"10.0.0.0/8"},
			PermittedEmailAddresses: []string{"example.com"},
			PermittedURIDomains:     []string{"example.com"},
		},
	})
	if err != nil {
		t.Fatalf("root issuance: %v", err)
	}

	leafKP := mustGenerateKeyPair(t, ECDSA_P256)
	issueLeaf := func(sans SANs) error {
		_, err := IssueCertificate(CertOptions{
			Type:       TypeLeaf,
			Subject:    pkix.Name{CommonName: "leaf"},
			SANs:       sans,
			TTLInHours: 24,
			KeyPair:    leafKP,
			ParentCert: root,
			ParentKey:  rootKP.PrivateKey,
		})
		return err
	}
	if err := issueLeaf(SANs{DNSNames: []string{"app.example.com"}}); err != nil {
		t.Fatalf("permitted DNS rejected: %v", err)
	}
	if err := issueLeaf(SANs{DNSNames: []string{"evil.test"}}); err == nil {
		t.Fatal("expected non-permitted DNS to be rejected")
	}
	if err := issueLeaf(SANs{DNSNames: []string{"bad.example.com"}}); err == nil {
		t.Fatal("expected excluded DNS to be rejected")
	}
	if err := issueLeaf(SANs{IPAddresses: []net.IP{net.ParseIP("10.1.2.3")}}); err != nil {
		t.Fatalf("permitted IP rejected: %v", err)
	}
	if err := issueLeaf(SANs{IPAddresses: []net.IP{net.ParseIP("192.168.1.1")}}); err == nil {
		t.Fatal("expected non-permitted IP to be rejected")
	}
	if err := issueLeaf(SANs{EmailAddresses: []string{"ops@example.com"}}); err != nil {
		t.Fatalf("permitted email rejected: %v", err)
	}
	if err := issueLeaf(SANs{EmailAddresses: []string{"ops@evil.test"}}); err == nil {
		t.Fatal("expected non-permitted email to be rejected")
	}
	okURL, _ := url.Parse("https://app.example.com/x")
	badURL, _ := url.Parse("https://evil.test/x")
	if err := issueLeaf(SANs{URIs: []*url.URL{okURL}}); err != nil {
		t.Fatalf("permitted URI rejected: %v", err)
	}
	if err := issueLeaf(SANs{URIs: []*url.URL{badURL}}); err == nil {
		t.Fatal("expected non-permitted URI to be rejected")
	}

	badChild := &NameConstraints{PermittedDNSDomains: []string{"other.test"}}
	if _, err := IssueCertificate(CertOptions{
		Type:            TypeIntermediate,
		Subject:         pkix.Name{CommonName: "Bad Intermediate"},
		TTLInHours:      24,
		KeyPair:         mustGenerateKeyPair(t, ECDSA_P256),
		ParentCert:      root,
		ParentKey:       rootKP.PrivateKey,
		NameConstraints: badChild,
	}); err == nil {
		t.Fatal("expected non-nested DNS constraint to be rejected")
	}

	overlapChild := &NameConstraints{PermittedDNSDomains: []string{"bad.example.com"}}
	if _, err := IssueCertificate(CertOptions{
		Type:            TypeIntermediate,
		Subject:         pkix.Name{CommonName: "Overlap Intermediate"},
		TTLInHours:      24,
		KeyPair:         mustGenerateKeyPair(t, ECDSA_P256),
		ParentCert:      root,
		ParentKey:       rootKP.PrivateKey,
		NameConstraints: overlapChild,
	}); err == nil {
		t.Fatal("expected permitted DNS overlapping issuer excluded constraint to be rejected")
	}

	badIPChild := &NameConstraints{PermittedIPRanges: []string{"192.168.0.0/16"}}
	if _, err := IssueCertificate(CertOptions{
		Type:            TypeIntermediate,
		Subject:         pkix.Name{CommonName: "Bad IP Intermediate"},
		TTLInHours:      24,
		KeyPair:         mustGenerateKeyPair(t, ECDSA_P256),
		ParentCert:      root,
		ParentKey:       rootKP.PrivateKey,
		NameConstraints: badIPChild,
	}); err == nil {
		t.Fatal("expected non-nested IP constraint to be rejected")
	}

	badEmailChild := &NameConstraints{PermittedEmailAddresses: []string{"evil.test"}}
	if _, err := IssueCertificate(CertOptions{
		Type:            TypeIntermediate,
		Subject:         pkix.Name{CommonName: "Bad Email Intermediate"},
		TTLInHours:      24,
		KeyPair:         mustGenerateKeyPair(t, ECDSA_P256),
		ParentCert:      root,
		ParentKey:       rootKP.PrivateKey,
		NameConstraints: badEmailChild,
	}); err == nil {
		t.Fatal("expected non-nested email constraint to be rejected")
	}

	badURIChild := &NameConstraints{PermittedURIDomains: []string{"evil.test"}}
	if _, err := IssueCertificate(CertOptions{
		Type:            TypeIntermediate,
		Subject:         pkix.Name{CommonName: "Bad URI Intermediate"},
		TTLInHours:      24,
		KeyPair:         mustGenerateKeyPair(t, ECDSA_P256),
		ParentCert:      root,
		ParentKey:       rootKP.PrivateKey,
		NameConstraints: badURIChild,
	}); err == nil {
		t.Fatal("expected non-nested URI constraint to be rejected")
	}
}

func TestIssueCertificatePathLenAndPolicies(t *testing.T) {
	zero := 0
	rootKP := mustGenerateKeyPair(t, ECDSA_P256)
	root, err := IssueCertificate(CertOptions{
		Type:       TypeRootCA,
		Subject:    pkix.Name{CommonName: "PathLen Root"},
		TTLInHours: 8760,
		KeyPair:    rootKP,
		PathLen:    &zero,
		PolicyOIDs: []string{"1.2.3.4"},
	})
	if err != nil {
		t.Fatalf("root issuance: %v", err)
	}
	if !root.MaxPathLenZero || root.MaxPathLen != 0 {
		t.Fatalf("root MaxPathLen = %d zero=%v, want 0/true", root.MaxPathLen, root.MaxPathLenZero)
	}
	if len(root.Policies) != 1 {
		t.Fatalf("root policies = %v, want one policy", root.Policies)
	}

	if _, err := IssueCertificate(CertOptions{
		Type:       TypeLeaf,
		Subject:    pkix.Name{CommonName: "leaf"},
		TTLInHours: 24,
		KeyPair:    mustGenerateKeyPair(t, ECDSA_P256),
		ParentCert: root,
		ParentKey:  rootKP.PrivateKey,
		PathLen:    &zero,
	}); err == nil {
		t.Fatal("expected path length on leaf to be rejected")
	}

	one := 1
	inhibit := 2
	interKP := mustGenerateKeyPair(t, ECDSA_P256)
	inter, err := IssueCertificate(CertOptions{
		Type:             TypeRootCA,
		Subject:          pkix.Name{CommonName: "Inhibit Root"},
		TTLInHours:       8760,
		KeyPair:          interKP,
		PathLen:          &one,
		InhibitAnyPolicy: &inhibit,
	})
	if err != nil {
		t.Fatalf("inhibit root issuance: %v", err)
	}
	foundInhibit := false
	for _, ext := range inter.Extensions {
		if ext.Id.Equal([]int{2, 5, 29, 54}) {
			foundInhibit = true
		}
	}
	if !foundInhibit {
		t.Fatal("expected inhibitAnyPolicy extension")
	}

	negative := -1
	if _, err := IssueCertificate(CertOptions{
		Type:             TypeRootCA,
		Subject:          pkix.Name{CommonName: "Bad Inhibit"},
		TTLInHours:       24,
		KeyPair:          mustGenerateKeyPair(t, ECDSA_P256),
		InhibitAnyPolicy: &negative,
	}); err == nil {
		t.Fatal("expected negative inhibitAnyPolicy to be rejected")
	}

	if _, err := IssueCertificate(CertOptions{
		Type:       TypeRootCA,
		Subject:    pkix.Name{CommonName: "Bad Policy"},
		TTLInHours: 24,
		KeyPair:    mustGenerateKeyPair(t, ECDSA_P256),
		PolicyOIDs: []string{"3.1"},
	}); err == nil {
		t.Fatal("expected invalid policy OID to be rejected")
	}
}

func TestCompareFunctions(t *testing.T) {
	kp := mustGenerateKeyPair(t, ECDSA_P256)
	root, err := IssueCertificate(CertOptions{
		Type:       TypeRootCA,
		Subject:    pkix.Name{CommonName: "Compare Root", Organization: []string{"Org"}},
		TTLInHours: 8760,
		KeyPair:    kp,
	})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := IssueCertificate(CertOptions{
		Type:       TypeLeaf,
		Subject:    pkix.Name{CommonName: "leaf.example.com"},
		SANs:       SANs{DNSNames: []string{"leaf.example.com"}, EmailAddresses: []string{"a@example.com"}, IPAddresses: []net.IP{net.ParseIP("10.0.0.1")}},
		TTLInHours: 24,
		KeyPair:    mustGenerateKeyPair(t, ECDSA_P256),
		ParentCert: root,
		ParentKey:  kp.PrivateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if diffs := CompareCertificates(leaf, leaf); len(diffs) != 0 {
		t.Fatalf("identical cert diffs = %v", diffs)
	}
	other, err := IssueCertificate(CertOptions{
		Type:       TypeLeaf,
		Subject:    pkix.Name{CommonName: "other.example.com"},
		SANs:       SANs{DNSNames: []string{"other.example.com"}},
		TTLInHours: 48,
		KeyPair:    mustGenerateKeyPair(t, RSA_2048),
		ParentCert: root,
		ParentKey:  kp.PrivateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	diffs := CompareCertificates(leaf, other)
	if len(diffs) == 0 {
		t.Fatal("expected differences between distinct certificates")
	}
	fields := map[string]bool{}
	for _, d := range diffs {
		fields[d.Field] = true
	}
	for _, want := range []string{"Serial Number", "Subject CN", "Valid Until", "Public Key Alg", "SAN: DNS Names", "SAN: Email Addrs", "SAN: IP Addresses"} {
		if !fields[want] {
			t.Errorf("missing expected diff field %q in %v", want, fields)
		}
	}

	now := time.Now().UTC().Truncate(time.Second)
	crl1 := &x509.RevocationList{
		Number:     big.NewInt(1),
		Issuer:     pkix.Name{CommonName: "CA"},
		ThisUpdate: now,
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(10)},
		},
	}
	crl2 := &x509.RevocationList{
		Number:     big.NewInt(2),
		Issuer:     pkix.Name{CommonName: "CA"},
		ThisUpdate: now,
		NextUpdate: now.Add(2 * time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(20)},
			{SerialNumber: big.NewInt(30)},
		},
	}
	if diffs := CompareCRLs(crl1, crl1); len(diffs) != 0 {
		t.Fatalf("identical CRL diffs = %v", diffs)
	}
	crlDiffs := CompareCRLs(crl1, crl2)
	if len(crlDiffs) == 0 {
		t.Fatal("expected CRL differences")
	}
	crlFields := map[string]bool{}
	for _, d := range crlDiffs {
		crlFields[d.Field] = true
	}
	for _, want := range []string{"CRL Number", "Next Update", "Revoked Count", "Revoked Serial [A]", "Revoked Serial [14]"} {
		if !crlFields[want] {
			t.Errorf("missing expected CRL diff field %q in %v", want, crlFields)
		}
	}

	csr1 := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: "a"},
		SignatureAlgorithm: x509.SHA256WithRSA,
		PublicKey:          testRSAPublicKey(2048),
		DNSNames:           []string{"a.example.com"},
	}
	csr2 := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: "b"},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		PublicKey:          testRSAPublicKey(4096),
		DNSNames:           []string{"b.example.com"},
	}
	if diffs := CompareCSRs(csr1, csr1); len(diffs) != 0 {
		t.Fatalf("identical CSR diffs = %v", diffs)
	}
	csrDiffs := CompareCSRs(csr1, csr2)
	if len(csrDiffs) < 4 {
		t.Fatalf("expected CSR differences, got %v", csrDiffs)
	}
}

func TestExportChainAndBundle(t *testing.T) {
	kp := mustGenerateKeyPair(t, ECDSA_P256)
	root, err := IssueCertificate(CertOptions{
		Type:       TypeRootCA,
		Subject:    pkix.Name{CommonName: "Export Root"},
		TTLInHours: 8760,
		KeyPair:    kp,
	})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := IssueCertificate(CertOptions{
		Type:       TypeLeaf,
		Subject:    pkix.Name{CommonName: "export.example.com"},
		TTLInHours: 24,
		KeyPair:    mustGenerateKeyPair(t, ECDSA_P256),
		ParentCert: root,
		ParentKey:  kp.PrivateKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	chainPEM, err := GetPEMChain(leaf, []*x509.Certificate{root})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(chainPEM), "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("PEM chain block count = %d, want 2", strings.Count(string(chainPEM), "BEGIN CERTIFICATE"))
	}

	emptyPEM, err := GetPEMChain(nil, nil)
	if err != nil || len(emptyPEM) != 0 {
		t.Fatalf("empty chain = %q, %v", emptyPEM, err)
	}

	p7, err := GetPKCS7Chain(leaf, []*x509.Certificate{root})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(p7)
	if block == nil || block.Type != "PKCS7" {
		t.Fatalf("PKCS#7 block = %v", block)
	}

	bundle, err := GetPEMBundle(kp.PrivateKey, leaf, []*x509.Certificate{root})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(bundle), "BEGIN PRIVATE KEY") != 1 || strings.Count(string(bundle), "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("bundle blocks unexpected: %s", bundle)
	}
	emptyBundle, err := GetPEMBundle(nil, nil, nil)
	if err != nil || len(emptyBundle) != 0 {
		t.Fatalf("empty bundle = %q, %v", emptyBundle, err)
	}
}

func hasIssue(list []string, substr string) bool {
	for _, item := range list {
		if strings.Contains(item, substr) {
			return true
		}
	}
	return false
}

func testRSAPublicKey(bits int) *rsa.PublicKey {
	return &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1))}
}
