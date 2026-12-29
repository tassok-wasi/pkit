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
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"strings"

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
	if strings.TrimSpace(req.TTL) == "" {
		req.TTL = fmt.Sprintf("%dh", tpl.ValidityHours)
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
	if strings.TrimSpace(req.TTL) == "" {
		req.TTL = fmt.Sprintf("%dh", tpl.ValidityHours)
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
}
