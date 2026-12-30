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

package gen

import (
	"context"
	"crypto/x509/pkix"
	"time"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/service"
)

type ICACmd struct {
	CommonName            string   `name:"cn" required:"" help:"Common Name (CN) of the certificate subject."`
	Country               []string `name:"c" help:"Country (C) code(s) for the certificate subject."`
	Organization          []string `name:"org" help:"Organization (O) name(s) for the certificate subject."`
	OrganizationalUnit    []string `name:"ou" help:"Organizational Unit (OU) name(s) for the certificate subject."`
	Locality              []string `name:"locality" help:"Locality or city (L) name(s) for the certificate subject."`
	Province              []string `name:"st" help:"State or province (ST) name(s) for the certificate subject."`
	StreetAddress         []string `name:"street" help:"Street address(es) for the certificate subject."`
	PostalCode            []string `name:"postal-code" help:"Postal code(s) for the certificate subject."`
	TTL                   string   `name:"ttl" help:"Validity duration/time-to-live for the certificate (default: 17280h unless a template supplies it)."`
	KeyUsages             []string `name:"ku" enum:"digital-signature,content-commitment,key-encipherment,data-encipherment,key-agreement,cert-sign,crl-sign,encipher-only,decipher-only" help:"Key usage extensions to enable (can be specified multiple times or comma-separated)."`
	ExtKeyUsages          []string `name:"eku" enum:"any,server-auth,client-auth,code-signing,email-protection,time-stamping,ocsp-signing" help:"Extended key usage (EKU) extensions to enable (can be specified multiple times or comma-separated)."`
	PathLen               *int     `name:"path-len" help:"Maximum allowed path length for downstream CA certificates (omit for no constraint, 0 for leaf-only)."`
	CRLDistributionPoints []string `name:"cdp" help:"CRL Distribution Point URL(s) to embed in the certificate."`
	OCSPURLs              []string `name:"ocsp" help:"OCSP responder URL(s) for Authority Information Access."`
	CAIssuerURLs          []string `name:"ca-issuer" help:"CA Issuer certificate URL(s) for Authority Information Access."`

	IssuerID                string   `name:"iss" help:"ID of the issuing parent certificate."`
	KeyID                   string   `name:"kid" short:"k" help:"ID of the key pair; a new key is generated automatically when omitted."`
	KeyType                 string   `name:"key-type" help:"Algorithm for the automatically generated key pair (default: ed25519, unless a template supplies it)."`
	TemplateID              string   `name:"template" help:"ID of a certificate template to apply."`
	PermittedDNSDomains     []string `name:"permitted-dns" help:"Permitted DNS name constraint(s) for this CA."`
	ExcludedDNSDomains      []string `name:"excluded-dns" help:"Excluded DNS name constraint(s) for this CA."`
	PermittedIPRanges       []string `name:"permitted-ip" help:"Permitted IP/CIDR name constraint(s) for this CA."`
	ExcludedIPRanges        []string `name:"excluded-ip" help:"Excluded IP/CIDR name constraint(s) for this CA."`
	PermittedEmailAddresses []string `name:"permitted-email" help:"Permitted email name constraint(s) for this CA."`
	ExcludedEmailAddresses  []string `name:"excluded-email" help:"Excluded email name constraint(s) for this CA."`
	PermittedURIDomains     []string `name:"permitted-uri" help:"Permitted URI domain name constraint(s) for this CA."`
	ExcludedURIDomains      []string `name:"excluded-uri" help:"Excluded URI domain name constraint(s) for this CA."`
	PolicyOIDs              []string `name:"policy-oid" help:"Certificate policy OID(s) to embed (repeatable)."`
	InhibitAnyPolicy        *int     `name:"inhibit-any-policy" help:"inhibitAnyPolicy value for a CA certificate (0 or greater)."`
}

func (ic *ICACmd) Run(ctx context.Context, svc *service.Service) error {
	ttl := ic.TTL
	if ttl == "" && ic.TemplateID == "" {
		ttl = "17280h"
	}
	var notBefore, notAfter time.Time
	if ttl != "" {
		var err error
		notBefore, notAfter, err = service.ValidityFromTTL(ttl)
		if err != nil {
			return err
		}
	}
	detail, err := svc.IssueCertificateDetail(ctx, service.IssueRequest{
		Type: pki.TypeIntermediate,
		Subject: pkix.Name{
			Country:            ic.Country,
			Organization:       ic.Organization,
			OrganizationalUnit: ic.OrganizationalUnit,
			Locality:           ic.Locality,
			Province:           ic.Province,
			StreetAddress:      ic.StreetAddress,
			PostalCode:         ic.PostalCode,
			CommonName:         ic.CommonName,
		},
		NotBefore:               notBefore,
		NotAfter:                notAfter,
		KeyID:                   ic.KeyID,
		KeyType:                 ic.KeyType,
		IssuerID:                ic.IssuerID,
		KeyUsages:               ic.KeyUsages,
		ExtKeyUsages:            ic.ExtKeyUsages,
		PathLen:                 ic.PathLen,
		PermittedDNSDomains:     ic.PermittedDNSDomains,
		ExcludedDNSDomains:      ic.ExcludedDNSDomains,
		PermittedIPRanges:       ic.PermittedIPRanges,
		ExcludedIPRanges:        ic.ExcludedIPRanges,
		PermittedEmailAddresses: ic.PermittedEmailAddresses,
		ExcludedEmailAddresses:  ic.ExcludedEmailAddresses,
		PermittedURIDomains:     ic.PermittedURIDomains,
		ExcludedURIDomains:      ic.ExcludedURIDomains,
		PolicyOIDs:              ic.PolicyOIDs,
		InhibitAnyPolicy:        ic.InhibitAnyPolicy,
		TemplateID:              ic.TemplateID,
		CRLDistributionPoints:   ic.CRLDistributionPoints,
		OCSPURLs:                ic.OCSPURLs,
		CAIssuerURLs:            ic.CAIssuerURLs,
	})
	if err != nil {
		return err
	}
	ui.FromContext(ctx).Success("Certificate created: %s (serial %s, type %s)", detail.ID, detail.SerialNumber, detail.Type)
	return nil
}
