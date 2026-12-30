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

package cert

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"net"
	"strings"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/crypto"
	"github.com/tassok-wasi/pkit/internal/service"
	"github.com/tassok-wasi/pkit/internal/util"
)

type InspectCmd struct {
	ID          string `arg:"" help:"ID of the certificate to inspect."`
	Fingerprint bool   `name:"fingerprint" short:"f" help:"Display SHA-1 and SHA-256 certificate fingerprints."`
	Usage       bool   `name:"key-usages" short:"u" help:"Display X.509 key usage and extended key usage flags."`
	Extensions  bool   `name:"extensions" short:"e" help:"Display X.509 structural extension attributes."`
	JSON        bool   `name:"json" short:"j" help:"Output certificate details in JSON format."`
}

type JSONOutput struct {
	ID           string   `json:"id"`
	Status       string   `json:"status"`
	Type         string   `json:"type"`
	Subject      string   `json:"subject"`
	Issuer       string   `json:"issuer"`
	SerialNumber string   `json:"serial_number"`
	SignatureAlg string   `json:"signature_algorithm"`
	KeyAlgo      string   `json:"key_algorithm"`
	KeySize      string   `json:"key_size"`
	NotBefore    string   `json:"not_before"`
	NotAfter     string   `json:"not_after"`
	DNSNames     []string `json:"dns_names,omitempty"`
	IPAddresses  []string `json:"ip_addresses,omitempty"`
	IsCA         bool     `json:"is_ca"`
	KeyUsages    []string `json:"key_usages,omitempty"`
	ExtKeyUsages []string `json:"ext_key_usages,omitempty"`
	SHA1         string   `json:"sha1_fingerprint,omitempty"`
	SHA256       string   `json:"sha256_fingerprint,omitempty"`

	PermittedDNSDomains     []string `json:"permitted_dns_domains,omitempty"`
	ExcludedDNSDomains      []string `json:"excluded_dns_domains,omitempty"`
	PermittedIPRanges       []string `json:"permitted_ip_ranges,omitempty"`
	ExcludedIPRanges        []string `json:"excluded_ip_ranges,omitempty"`
	PermittedEmailAddresses []string `json:"permitted_email_addresses,omitempty"`
	ExcludedEmailAddresses  []string `json:"excluded_email_addresses,omitempty"`
	PermittedURIDomains     []string `json:"permitted_uri_domains,omitempty"`
	ExcludedURIDomains      []string `json:"excluded_uri_domains,omitempty"`
	PolicyOIDs              []string `json:"policy_oids,omitempty"`
	InhibitAnyPolicy        *int     `json:"inhibit_any_policy,omitempty"`
}

func (ic *InspectCmd) Run(ctx context.Context, svc *service.Service) error {
	detail, err := svc.GetCertificateDetail(ctx, ic.ID)
	if err != nil {
		return err
	}
	cert, err := svc.GetParsedCertificate(ctx, ic.ID)
	if err != nil {
		return err
	}

	keyAlgo, keySize := crypto.GetKeyDetails(cert.PublicKey)

	if ic.JSON {
		return ic.outputJSON(ctx, detail, cert, keyAlgo, keySize)
	}

	return ic.outputPretty(ctx, detail, cert, keyAlgo, keySize)
}

func (ic *InspectCmd) outputJSON(ctx context.Context, detail service.CertificateDetail, cert *x509.Certificate, keyAlgo, keySize string) error {
	p := ui.FromContext(ctx)
	out := JSONOutput{
		ID:                      detail.ID,
		Status:                  detail.Status,
		Type:                    detail.Type,
		Subject:                 cert.Subject.String(),
		Issuer:                  cert.Issuer.String(),
		SerialNumber:            fmt.Sprintf("%x", cert.SerialNumber),
		SignatureAlg:            cert.SignatureAlgorithm.String(),
		KeyAlgo:                 keyAlgo,
		KeySize:                 keySize,
		NotBefore:               ui.FormatTime(cert.NotBefore),
		NotAfter:                ui.FormatTime(cert.NotAfter),
		DNSNames:                cert.DNSNames,
		IsCA:                    cert.IsCA,
		PermittedDNSDomains:     cert.PermittedDNSDomains,
		ExcludedDNSDomains:      cert.ExcludedDNSDomains,
		PermittedEmailAddresses: cert.PermittedEmailAddresses,
		ExcludedEmailAddresses:  cert.ExcludedEmailAddresses,
		PermittedURIDomains:     cert.PermittedURIDomains,
		ExcludedURIDomains:      cert.ExcludedURIDomains,
	}
	for _, network := range cert.PermittedIPRanges {
		out.PermittedIPRanges = append(out.PermittedIPRanges, network.String())
	}
	for _, network := range cert.ExcludedIPRanges {
		out.ExcludedIPRanges = append(out.ExcludedIPRanges, network.String())
	}
	for _, oid := range cert.PolicyIdentifiers {
		out.PolicyOIDs = append(out.PolicyOIDs, oid.String())
	}
	if cert.InhibitAnyPolicyZero {
		zero := 0
		out.InhibitAnyPolicy = &zero
	} else if cert.InhibitAnyPolicy > 0 {
		v := cert.InhibitAnyPolicy
		out.InhibitAnyPolicy = &v
	}

	for _, ip := range cert.IPAddresses {
		out.IPAddresses = append(out.IPAddresses, ip.String())
	}

	if ic.Usage {
		out.KeyUsages = crypto.MarshalKeyUsage(cert.KeyUsage)
	}

	if ic.Extensions {
		out.ExtKeyUsages = crypto.MarshalExtKeyUsages(cert.ExtKeyUsage)
	}

	if ic.Fingerprint {
		sum1 := sha1.Sum(cert.Raw)
		sum256 := sha256.Sum256(cert.Raw)
		out.SHA1 = util.FormatFingerprint(sum1[:])
		out.SHA256 = util.FormatFingerprint(sum256[:])
	}

	return p.JSON(out)
}

func (ic *InspectCmd) outputPretty(ctx context.Context, detail service.CertificateDetail, cert *x509.Certificate, keyAlgo, keySize string) error {
	p := ui.FromContext(ctx)
	p.Title("Certificate Inspection Report")
	p.Println()
	p.KVBlock([]ui.KV{
		{Key: "Certificate ID", Value: detail.ID},
		{Key: "Type", Value: detail.Type, ValueStyle: ui.CertTypeStyle(detail.Type)},
		{Key: "Status", Value: detail.Status, ValueStyle: ui.StatusStyle(detail.Status)},
	}, "")
	p.Rule()

	subject := []ui.KV{
		{Key: "Full DN", Value: cert.Subject.String()},
	}
	if cert.Subject.CommonName != "" {
		subject = append(subject, ui.KV{Key: "Common Name (CN)", Value: cert.Subject.CommonName})
	}
	if len(cert.Subject.Organization) > 0 {
		subject = append(subject, ui.KV{Key: "Organization (O)", Value: strings.Join(cert.Subject.Organization, ", ")})
	}
	if len(cert.Subject.Country) > 0 {
		subject = append(subject, ui.KV{Key: "Country (C)", Value: strings.Join(cert.Subject.Country, ", ")})
	}
	p.Section("Subject Identity")
	p.KVBlock(subject, "  ")
	p.Rule()

	p.Section("Issuer / Signer Identity")
	p.KVBlock([]ui.KV{
		{Key: "Full DN", Value: cert.Issuer.String()},
	}, "  ")
	p.Rule()

	p.Section("Cryptographic Metadata")
	p.KVBlock([]ui.KV{
		{Key: "Serial Number", Value: fmt.Sprintf("%x", cert.SerialNumber)},
		{Key: "Signature Alg", Value: cert.SignatureAlgorithm.String()},
		{Key: "Public Key", Value: fmt.Sprintf("%s (%s)", keyAlgo, keySize)},
	}, "  ")
	p.Rule()

	p.Section("Validity Lifecycle")
	p.KVBlock([]ui.KV{
		{Key: "Active From", Value: ui.FormatTime(cert.NotBefore)},
		{Key: "Expires On", Value: ui.FormatTime(cert.NotAfter)},
		{Key: "Remaining", Value: ui.RelativeExpiry(cert.NotAfter), ValueStyle: ui.ExpiryStyle(cert.NotAfter)},
	}, "  ")
	p.Rule()

	if len(cert.DNSNames) > 0 || len(cert.IPAddresses) > 0 || len(cert.EmailAddresses) > 0 {
		san := []ui.KV{}
		if len(cert.DNSNames) > 0 {
			san = append(san, ui.KV{Key: "DNS Domains", Value: strings.Join(cert.DNSNames, ", ")})
		}
		if len(cert.IPAddresses) > 0 {
			ips := make([]string, len(cert.IPAddresses))
			for i, ip := range cert.IPAddresses {
				ips[i] = ip.String()
			}
			san = append(san, ui.KV{Key: "IP Addresses", Value: strings.Join(ips, ", ")})
		}
		if len(cert.EmailAddresses) > 0 {
			san = append(san, ui.KV{Key: "Email Addresses", Value: strings.Join(cert.EmailAddresses, ", ")})
		}
		p.Section("Subject Alternative Names (SAN)")
		p.KVBlock(san, "  ")
		p.Rule()
	}

	constraintPairs := []ui.KV{}
	addKV := func(key, value string) {
		if value != "" {
			constraintPairs = append(constraintPairs, ui.KV{Key: key, Value: value})
		}
	}
	addKV("Permitted DNS", strings.Join(cert.PermittedDNSDomains, ", "))
	addKV("Excluded DNS", strings.Join(cert.ExcludedDNSDomains, ", "))
	ipList := func(ranges []*net.IPNet) string {
		values := make([]string, 0, len(ranges))
		for _, r := range ranges {
			values = append(values, r.String())
		}
		return strings.Join(values, ", ")
	}
	addKV("Permitted IP", ipList(cert.PermittedIPRanges))
	addKV("Excluded IP", ipList(cert.ExcludedIPRanges))
	addKV("Permitted email", strings.Join(cert.PermittedEmailAddresses, ", "))
	addKV("Excluded email", strings.Join(cert.ExcludedEmailAddresses, ", "))
	addKV("Permitted URI", strings.Join(cert.PermittedURIDomains, ", "))
	addKV("Excluded URI", strings.Join(cert.ExcludedURIDomains, ", "))
	policyList := make([]string, 0, len(cert.PolicyIdentifiers))
	for _, oid := range cert.PolicyIdentifiers {
		policyList = append(policyList, oid.String())
	}
	addKV("Policy OIDs", strings.Join(policyList, ", "))
	if cert.InhibitAnyPolicyZero {
		addKV("Inhibit Any Policy", "0")
	} else if cert.InhibitAnyPolicy > 0 {
		addKV("Inhibit Any Policy", fmt.Sprintf("%d", cert.InhibitAnyPolicy))
	}
	if len(constraintPairs) > 0 {
		p.Section("Policy and Name Constraints")
		p.KVBlock(constraintPairs, "  ")
		p.Rule()
	}

	if ic.Fingerprint {
		sum1 := sha1.Sum(cert.Raw)
		sum256 := sha256.Sum256(cert.Raw)
		p.Section("Certificate Fingerprints")
		p.KVBlock([]ui.KV{
			{Key: "SHA-1", Value: util.FormatFingerprint(sum1[:])},
			{Key: "SHA-256", Value: util.FormatFingerprint(sum256[:])},
		}, "  ")
		p.Rule()
	}

	if ic.Usage {
		usages := crypto.MarshalKeyUsage(cert.KeyUsage)
		value := "None Specified"
		if len(usages) > 0 {
			value = strings.Join(usages, ", ")
		}
		p.Section("Key Usage")
		p.KVBlock([]ui.KV{{Key: "Intended Key Usages", Value: value}}, "  ")
		p.Rule()
	}

	if ic.Extensions {
		usages := crypto.MarshalExtKeyUsages(cert.ExtKeyUsage)
		value := "None Specified"
		if len(usages) > 0 {
			value = strings.Join(usages, ", ")
		}
		p.Section("Extended Key Usage")
		p.KVBlock([]ui.KV{{Key: "Extended Key Usages", Value: value}}, "  ")
		p.Rule()
	}

	if !ic.Usage && !ic.Extensions {
		p.Section("Basic Constraints")
		p.KVBlock([]ui.KV{{Key: "Is CA Certificate", Value: fmt.Sprintf("%t", cert.IsCA)}}, "  ")
		p.Rule()
	}

	return nil
}
