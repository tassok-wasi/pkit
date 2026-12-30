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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	pkgerr "github.com/tassok-wasi/pkit/internal/err"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/tassok-wasi/pkit/internal/util"
)

func (s *Service) loadTemplate(ctx context.Context, id string) (*sqlc.CertificateTemplate, []sqlc.CertificateTemplateSan, error) {
	if strings.TrimSpace(id) == "" {
		return nil, nil, nil
	}
	tpl, err := s.q.GetCertificateTemplateByID(ctx, id)
	if err != nil {
		return nil, nil, dbError("certificate template", err)
	}
	sans, err := s.q.ListCertificateTemplateSANs(ctx, tpl.ID)
	if err != nil {
		return nil, nil, dbError("certificate template SANs", err)
	}
	return &tpl, sans, nil
}

func fillSubjectString(dst *string, tpl sql.NullString) {
	if strings.TrimSpace(*dst) == "" && tpl.Valid {
		*dst = tpl.String
	}
}

func fillSubjectSlice(dst *[]string, tpl sql.NullString) {
	if len(*dst) == 0 && tpl.Valid && strings.TrimSpace(tpl.String) != "" {
		*dst = util.SplitCSV(tpl.String)
	}
}

func applyIssueTemplate(req *IssueRequest, tpl *sqlc.CertificateTemplate, tplSANs []sqlc.CertificateTemplateSan) error {
	if tpl == nil {
		return nil
	}
	if req.Type == "" {
		req.Type = pki.CertType(tpl.CertType)
	}
	if req.NotAfter.IsZero() && tpl.ValidityHours > 0 {
		now := time.Now().UTC()
		if req.NotBefore.IsZero() {
			req.NotBefore = now
		}
		req.NotAfter = req.NotBefore.Add(time.Duration(tpl.ValidityHours) * time.Hour)
	}
	if strings.TrimSpace(req.KeyType) == "" {
		req.KeyType = tpl.KeyAlgorithm
	}
	if len(req.KeyUsages) == 0 && strings.TrimSpace(tpl.KeyUsage.String) != "" {
		req.KeyUsages = util.SplitCSV(tpl.KeyUsage.String)
	}
	if len(req.ExtKeyUsages) == 0 && strings.TrimSpace(tpl.ExtendedKeyUsage.String) != "" {
		req.ExtKeyUsages = util.SplitCSV(tpl.ExtendedKeyUsage.String)
	}
	if req.PathLen == nil && tpl.PathLength.Valid {
		v := int(tpl.PathLength.Int64)
		req.PathLen = &v
	}
	if len(req.CRLDistributionPoints) == 0 && strings.TrimSpace(tpl.CrlDistributionPoints.String) != "" {
		req.CRLDistributionPoints = util.SplitCSV(tpl.CrlDistributionPoints.String)
	}
	if len(req.OCSPURLs) == 0 && strings.TrimSpace(tpl.OcspUrls.String) != "" {
		req.OCSPURLs = util.SplitCSV(tpl.OcspUrls.String)
	}
	if len(req.CAIssuerURLs) == 0 && strings.TrimSpace(tpl.CaIssuerUrls.String) != "" {
		req.CAIssuerURLs = util.SplitCSV(tpl.CaIssuerUrls.String)
	}
	if len(req.PermittedDNSDomains) == 0 {
		req.PermittedDNSDomains = util.SplitCSV(tpl.PermittedDnsDomains.String)
	}
	if len(req.ExcludedDNSDomains) == 0 {
		req.ExcludedDNSDomains = util.SplitCSV(tpl.ExcludedDnsDomains.String)
	}
	if len(req.PermittedIPRanges) == 0 {
		req.PermittedIPRanges = util.SplitCSV(tpl.PermittedIpRanges.String)
	}
	if len(req.ExcludedIPRanges) == 0 {
		req.ExcludedIPRanges = util.SplitCSV(tpl.ExcludedIpRanges.String)
	}
	if len(req.PermittedEmailAddresses) == 0 {
		req.PermittedEmailAddresses = util.SplitCSV(tpl.PermittedEmailAddresses.String)
	}
	if len(req.ExcludedEmailAddresses) == 0 {
		req.ExcludedEmailAddresses = util.SplitCSV(tpl.ExcludedEmailAddresses.String)
	}
	if len(req.PermittedURIDomains) == 0 {
		req.PermittedURIDomains = util.SplitCSV(tpl.PermittedUriDomains.String)
	}
	if len(req.ExcludedURIDomains) == 0 {
		req.ExcludedURIDomains = util.SplitCSV(tpl.ExcludedUriDomains.String)
	}
	if len(req.PolicyOIDs) == 0 {
		req.PolicyOIDs = util.SplitCSV(tpl.PolicyOids.String)
	}
	if req.InhibitAnyPolicy == nil && tpl.InhibitAnyPolicy.Valid {
		v := int(tpl.InhibitAnyPolicy.Int64)
		req.InhibitAnyPolicy = &v
	}

	fillSubjectString(&req.Subject.CommonName, tpl.CommonName)
	fillSubjectSlice(&req.Subject.Organization, tpl.Organization)
	fillSubjectSlice(&req.Subject.OrganizationalUnit, tpl.OrganizationalUnit)
	fillSubjectSlice(&req.Subject.Locality, tpl.Locality)
	fillSubjectSlice(&req.Subject.Province, tpl.Province)
	fillSubjectSlice(&req.Subject.Country, tpl.Country)

	var dnsNames, emails []string
	var ips []net.IP
	var uris []*url.URL
	for _, san := range tplSANs {
		value := strings.TrimSpace(san.Value)
		if value == "" {
			continue
		}
		switch san.Kind {
		case "DNS":
			dnsNames = append(dnsNames, value)
		case "EMAIL":
			emails = append(emails, value)
		case "IP":
			ip := net.ParseIP(value)
			if ip == nil {
				return pkgerr.Validation("template contains invalid IP SAN %q", value)
			}
			ips = append(ips, ip)
		case "URI":
			u, err := url.Parse(value)
			if err != nil || u.Scheme == "" {
				return pkgerr.Validation("template contains invalid URI SAN %q", value)
			}
			uris = append(uris, u)
		}
	}
	if len(req.SANs.DNSNames) == 0 && len(dnsNames) > 0 {
		req.SANs.DNSNames = dnsNames
	}
	if len(req.SANs.EmailAddresses) == 0 && len(emails) > 0 {
		req.SANs.EmailAddresses = emails
	}
	if len(req.SANs.IPAddresses) == 0 && len(ips) > 0 {
		req.SANs.IPAddresses = ips
	}
	if len(req.SANs.URIs) == 0 && len(uris) > 0 {
		req.SANs.URIs = uris
	}
	return nil
}

func applySignCSRTemplate(req *SignCSRRequest, tpl *sqlc.CertificateTemplate) {
	if tpl == nil {
		return
	}
	if req.Type == "" {
		req.Type = tpl.CertType
	}
	if req.NotAfter.IsZero() && tpl.ValidityHours > 0 {
		now := time.Now().UTC()
		if req.NotBefore.IsZero() {
			req.NotBefore = now
		}
		req.NotAfter = req.NotBefore.Add(time.Duration(tpl.ValidityHours) * time.Hour)
	}
	if len(req.KeyUsages) == 0 && strings.TrimSpace(tpl.KeyUsage.String) != "" {
		req.KeyUsages = util.SplitCSV(tpl.KeyUsage.String)
	}
	if len(req.ExtKeyUsages) == 0 && strings.TrimSpace(tpl.ExtendedKeyUsage.String) != "" {
		req.ExtKeyUsages = util.SplitCSV(tpl.ExtendedKeyUsage.String)
	}
	if req.PathLen == nil && tpl.PathLength.Valid {
		v := int(tpl.PathLength.Int64)
		req.PathLen = &v
	}
	if len(req.CRLDistributionPoints) == 0 && strings.TrimSpace(tpl.CrlDistributionPoints.String) != "" {
		req.CRLDistributionPoints = util.SplitCSV(tpl.CrlDistributionPoints.String)
	}
	if len(req.OCSPURLs) == 0 && strings.TrimSpace(tpl.OcspUrls.String) != "" {
		req.OCSPURLs = util.SplitCSV(tpl.OcspUrls.String)
	}
	if len(req.CAIssuerURLs) == 0 && strings.TrimSpace(tpl.CaIssuerUrls.String) != "" {
		req.CAIssuerURLs = util.SplitCSV(tpl.CaIssuerUrls.String)
	}
	if len(req.PermittedDNSDomains) == 0 {
		req.PermittedDNSDomains = util.SplitCSV(tpl.PermittedDnsDomains.String)
	}
	if len(req.ExcludedDNSDomains) == 0 {
		req.ExcludedDNSDomains = util.SplitCSV(tpl.ExcludedDnsDomains.String)
	}
	if len(req.PermittedIPRanges) == 0 {
		req.PermittedIPRanges = util.SplitCSV(tpl.PermittedIpRanges.String)
	}
	if len(req.ExcludedIPRanges) == 0 {
		req.ExcludedIPRanges = util.SplitCSV(tpl.ExcludedIpRanges.String)
	}
	if len(req.PermittedEmailAddresses) == 0 {
		req.PermittedEmailAddresses = util.SplitCSV(tpl.PermittedEmailAddresses.String)
	}
	if len(req.ExcludedEmailAddresses) == 0 {
		req.ExcludedEmailAddresses = util.SplitCSV(tpl.ExcludedEmailAddresses.String)
	}
	if len(req.PermittedURIDomains) == 0 {
		req.PermittedURIDomains = util.SplitCSV(tpl.PermittedUriDomains.String)
	}
	if len(req.ExcludedURIDomains) == 0 {
		req.ExcludedURIDomains = util.SplitCSV(tpl.ExcludedUriDomains.String)
	}
	if len(req.PolicyOIDs) == 0 {
		req.PolicyOIDs = util.SplitCSV(tpl.PolicyOids.String)
	}
	if req.InhibitAnyPolicy == nil && tpl.InhibitAnyPolicy.Valid {
		v := int(tpl.InhibitAnyPolicy.Int64)
		req.InhibitAnyPolicy = &v
	}
}

func nameConstraintsFromTemplate(tpl *sqlc.CertificateTemplate) *pki.NameConstraints {
	if tpl == nil {
		return nil
	}
	nc := &pki.NameConstraints{
		PermittedDNSDomains:     util.SplitCSV(tpl.PermittedDnsDomains.String),
		ExcludedDNSDomains:      util.SplitCSV(tpl.ExcludedDnsDomains.String),
		PermittedIPRanges:       util.SplitCSV(tpl.PermittedIpRanges.String),
		ExcludedIPRanges:        util.SplitCSV(tpl.ExcludedIpRanges.String),
		PermittedEmailAddresses: util.SplitCSV(tpl.PermittedEmailAddresses.String),
		ExcludedEmailAddresses:  util.SplitCSV(tpl.ExcludedEmailAddresses.String),
		PermittedURIDomains:     util.SplitCSV(tpl.PermittedUriDomains.String),
		ExcludedURIDomains:      util.SplitCSV(tpl.ExcludedUriDomains.String),
	}
	if nc.IsEmpty() {
		return nil
	}
	return nc
}

func policyOIDsFromTemplate(tpl *sqlc.CertificateTemplate) []string {
	if tpl == nil {
		return nil
	}
	return util.SplitCSV(tpl.PolicyOids.String)
}

func inhibitAnyPolicyFromTemplate(tpl *sqlc.CertificateTemplate) *int {
	if tpl == nil || !tpl.InhibitAnyPolicy.Valid {
		return nil
	}
	v := int(tpl.InhibitAnyPolicy.Int64)
	return &v
}

func nameConstraintsFromCert(cert *x509.Certificate) *pki.NameConstraints {
	if cert == nil {
		return nil
	}
	ipStrings := func(ranges []*net.IPNet) []string {
		out := make([]string, 0, len(ranges))
		for _, r := range ranges {
			out = append(out, r.String())
		}
		return out
	}
	nc := &pki.NameConstraints{
		PermittedDNSDomains:     append([]string(nil), cert.PermittedDNSDomains...),
		ExcludedDNSDomains:      append([]string(nil), cert.ExcludedDNSDomains...),
		PermittedIPRanges:       ipStrings(cert.PermittedIPRanges),
		ExcludedIPRanges:        ipStrings(cert.ExcludedIPRanges),
		PermittedEmailAddresses: append([]string(nil), cert.PermittedEmailAddresses...),
		ExcludedEmailAddresses:  append([]string(nil), cert.ExcludedEmailAddresses...),
		PermittedURIDomains:     append([]string(nil), cert.PermittedURIDomains...),
		ExcludedURIDomains:      append([]string(nil), cert.ExcludedURIDomains...),
	}
	if nc.IsEmpty() {
		return nil
	}
	return nc
}

func policyOIDsFromCert(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	out := make([]string, 0, len(cert.PolicyIdentifiers))
	for _, oid := range cert.PolicyIdentifiers {
		out = append(out, oid.String())
	}
	return out
}

func inhibitAnyPolicyFromCert(cert *x509.Certificate) *int {
	if cert == nil {
		return nil
	}
	if cert.InhibitAnyPolicyZero {
		v := 0
		return &v
	}
	if cert.InhibitAnyPolicy > 0 {
		v := cert.InhibitAnyPolicy
		return &v
	}
	return nil
}

// validateCSRTemplatePolicy enforces a template as an issuance policy for a
// pending CSR. Defaults have already been applied to req; this rejects
// explicit requests that exceed the template's limits.
func validateCSRTemplatePolicy(req *SignCSRRequest, tpl *sqlc.CertificateTemplate, tplSANs []sqlc.CertificateTemplateSan, csr *x509.CertificateRequest, hours int) error {
	if tpl == nil {
		return nil
	}
	if req.Type != "" && req.Type != tpl.CertType {
		return pkgerr.Validation("CSR signing policy: certificate type %q is not allowed by template %s (allowed: %s)", req.Type, tpl.Name, tpl.CertType)
	}
	if tpl.KeyAlgorithm != "" {
		actual := keyAlgorithmName(csr.PublicKey)
		if !strings.EqualFold(actual, tpl.KeyAlgorithm) {
			return pkgerr.Validation("CSR signing policy: key type %q is not allowed by template %s (allowed: %s)", actual, tpl.Name, tpl.KeyAlgorithm)
		}
	}
	if hours > int(tpl.ValidityHours) {
		return pkgerr.Validation("CSR signing policy: requested validity %dh exceeds template %s cap of %dh", hours, tpl.Name, tpl.ValidityHours)
	}
	if len(util.SplitCSV(tpl.KeyUsage.String)) > 0 {
		allowed := make(map[string]bool)
		for _, v := range util.SplitCSV(tpl.KeyUsage.String) {
			allowed[strings.ToLower(strings.TrimSpace(v))] = true
		}
		for _, v := range req.KeyUsages {
			if !allowed[strings.ToLower(strings.TrimSpace(v))] {
				return pkgerr.Validation("CSR signing policy: key usage %q is not allowed by template %s", v, tpl.Name)
			}
		}
	}
	if len(util.SplitCSV(tpl.ExtendedKeyUsage.String)) > 0 {
		allowed := make(map[string]bool)
		for _, v := range util.SplitCSV(tpl.ExtendedKeyUsage.String) {
			allowed[strings.ToLower(strings.TrimSpace(v))] = true
		}
		for _, v := range req.ExtKeyUsages {
			if !allowed[strings.ToLower(strings.TrimSpace(v))] {
				return pkgerr.Validation("CSR signing policy: extended key usage %q is not allowed by template %s", v, tpl.Name)
			}
		}
	}
	if tpl.PathLength.Valid && req.PathLen != nil && *req.PathLen > int(tpl.PathLength.Int64) {
		return pkgerr.Validation("CSR signing policy: path length %d exceeds template %s cap of %d", *req.PathLen, tpl.Name, tpl.PathLength.Int64)
	}
	if len(tplSANs) > 0 {
		allowed := make(map[string]bool, len(tplSANs))
		for _, san := range tplSANs {
			allowed[strings.ToUpper(san.Kind)+"\x00"+strings.ToLower(strings.TrimSpace(san.Value))] = true
		}
		check := func(kind, value string) error {
			if !allowed[kind+"\x00"+strings.ToLower(strings.TrimSpace(value))] {
				return pkgerr.Validation("CSR signing policy: %s SAN %q is not allowed by template %s", kind, value, tpl.Name)
			}
			return nil
		}
		for _, v := range csr.DNSNames {
			if err := check("DNS", v); err != nil {
				return err
			}
		}
		for _, v := range csr.IPAddresses {
			if err := check("IP", v.String()); err != nil {
				return err
			}
		}
		for _, v := range csr.EmailAddresses {
			if err := check("EMAIL", v); err != nil {
				return err
			}
		}
		for _, v := range csr.URIs {
			if err := check("URI", v.String()); err != nil {
				return err
			}
		}
	}
	return nil
}

func keyAlgorithmName(publicKey any) string {
	switch pub := publicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("rsa-%d", pub.N.BitLen())
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ecdsa-%d", pub.Curve.Params().BitSize)
	case ed25519.PublicKey:
		return "ed25519"
	default:
		return ""
	}
}

// applyTemplateSANs populates dst from template SAN rows.
func applyTemplateSANs(dst *pki.SANs, tplSANs []sqlc.CertificateTemplateSan) error {
	for _, san := range tplSANs {
		value := strings.TrimSpace(san.Value)
		if value == "" {
			continue
		}
		switch san.Kind {
		case "DNS":
			dst.DNSNames = append(dst.DNSNames, value)
		case "EMAIL":
			dst.EmailAddresses = append(dst.EmailAddresses, value)
		case "IP":
			ip := net.ParseIP(value)
			if ip == nil {
				return pkgerr.Validation("template contains invalid IP SAN %q", value)
			}
			dst.IPAddresses = append(dst.IPAddresses, ip)
		case "URI":
			u, err := url.Parse(value)
			if err != nil || u.Scheme == "" {
				return pkgerr.Validation("template contains invalid URI SAN %q", value)
			}
			dst.URIs = append(dst.URIs, u)
		}
	}
	return nil
}
