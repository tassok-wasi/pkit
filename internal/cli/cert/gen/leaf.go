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
	"github.com/tassok-wasi/pkit/internal/crypto"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/service"
)

type LeafCmd struct {
	CommonName            string   `name:"cn" required:"" help:"Common Name (CN) of the certificate subject."`
	Country               []string `name:"c" help:"Country (C) code(s) for the certificate subject."`
	Organization          []string `name:"org" help:"Organization (O) name(s) for the certificate subject."`
	OrganizationalUnit    []string `name:"ou" help:"Organizational Unit (OU) name(s) for the certificate subject."`
	Locality              []string `name:"locality" help:"Locality or city (L) name(s) for the certificate subject."`
	Province              []string `name:"st" help:"State or province (ST) name(s) for the certificate subject."`
	StreetAddress         []string `name:"street" help:"Street address(es) for the certificate subject."`
	PostalCode            []string `name:"postal-code" help:"Postal code(s) for the certificate subject."`
	TTL                   string   `name:"ttl" help:"Validity duration/time-to-live for the certificate (default: 8760h unless a template supplies it)."`
	DNSNames              []string `name:"dns" help:"DNS Subject Alternative Names (SANs)."`
	EmailAddresses        []string `name:"email" help:"Email Subject Alternative Names (SANs)."`
	IPAddresses           []string `name:"ip" help:"IP address Subject Alternative Names (SANs)."`
	URIs                  []string `name:"uri" help:"URI Subject Alternative Names (SANs)."`
	KeyUsages             []string `name:"ku" enum:"digital-signature,content-commitment,key-encipherment,data-encipherment,key-agreement,cert-sign,crl-sign,encipher-only,decipher-only" help:"Key usage extensions to enable (can be specified multiple times or comma-separated)."`
	ExtKeyUsages          []string `name:"eku" enum:"any,server-auth,client-auth,code-signing,email-protection,time-stamping,ocsp-signing" help:"Extended key usage (EKU) extensions to enable (can be specified multiple times or comma-separated)."`
	CRLDistributionPoints []string `name:"cdp" help:"CRL Distribution Point URL(s) to embed in the certificate."`
	OCSPURLs              []string `name:"ocsp" help:"OCSP responder URL(s) for Authority Information Access."`
	CAIssuerURLs          []string `name:"ca-issuer" help:"CA Issuer certificate URL(s) for Authority Information Access."`

	IssuerID   string   `name:"iss" help:"ID of the issuing parent certificate."`
	KeyID      string   `name:"kid" short:"k" help:"ID of the key pair; a new key is generated automatically when omitted."`
	KeyType    string   `name:"key-type" help:"Algorithm for the automatically generated key pair (default: ed25519, unless a template supplies it)."`
	TemplateID string   `name:"template" help:"ID of a certificate template to apply."`
	PolicyOIDs []string `name:"policy-oid" help:"Certificate policy OID(s) to embed (repeatable)."`
}

func (lc *LeafCmd) Run(ctx context.Context, svc *service.Service) error {
	netIps, err := crypto.ToNetIPs(lc.IPAddresses)
	if err != nil {
		return err
	}
	urls, err := crypto.ToURLs(lc.URIs)
	if err != nil {
		return err
	}

	ttl := lc.TTL
	if ttl == "" && lc.TemplateID == "" {
		ttl = "8760h"
	}
	var notBefore, notAfter time.Time
	if ttl != "" {
		notBefore, notAfter, err = service.ValidityFromTTL(ttl)
		if err != nil {
			return err
		}
	}
	detail, err := svc.IssueCertificateDetail(ctx, service.IssueRequest{
		Type: pki.TypeLeaf,
		Subject: pkix.Name{
			Country:            lc.Country,
			Organization:       lc.Organization,
			OrganizationalUnit: lc.OrganizationalUnit,
			Locality:           lc.Locality,
			Province:           lc.Province,
			StreetAddress:      lc.StreetAddress,
			PostalCode:         lc.PostalCode,
			CommonName:         lc.CommonName,
		},
		SANs: pki.SANs{
			DNSNames:       lc.DNSNames,
			EmailAddresses: lc.EmailAddresses,
			IPAddresses:    netIps,
			URIs:           urls,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyID:                 lc.KeyID,
		KeyType:               lc.KeyType,
		IssuerID:              lc.IssuerID,
		KeyUsages:             lc.KeyUsages,
		ExtKeyUsages:          lc.ExtKeyUsages,
		PolicyOIDs:            lc.PolicyOIDs,
		TemplateID:            lc.TemplateID,
		CRLDistributionPoints: lc.CRLDistributionPoints,
		OCSPURLs:              lc.OCSPURLs,
		CAIssuerURLs:          lc.CAIssuerURLs,
	})
	if err != nil {
		return err
	}
	ui.FromContext(ctx).Success("Certificate created: %s (serial %s, type %s)", detail.ID, detail.SerialNumber, detail.Type)
	return nil
}
