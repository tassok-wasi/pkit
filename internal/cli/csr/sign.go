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

package csr

import (
	"context"
	"time"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type SignCmd struct {
	ID                    string   `arg:"" help:"ID of the CSR to sign."`
	Type                  string   `name:"type" help:"Type of certificate to issue (default: LEAF unless a template supplies it)."`
	TTL                   string   `name:"ttl" help:"Validity duration/time-to-live for the issued certificate (default: 8760h unless a template supplies it)."`
	KeyUsages             []string `name:"ku" enum:"digital-signature,content-commitment,key-encipherment,data-encipherment,key-agreement,cert-sign,crl-sign,encipher-only,decipher-only" help:"Key usage extensions to enable (can be specified multiple times or comma-separated)."`
	ExtKeyUsages          []string `name:"eku" enum:"any,server-auth,client-auth,code-signing,email-protection,time-stamping,ocsp-signing" help:"Extended key usage (EKU) extensions to enable (can be specified multiple times or comma-separated)."`
	PathLen               *int     `name:"path-len" help:"Maximum allowed path length for downstream CA certificates (omit for no constraint, 0 for leaf-only)."`
	CRLDistributionPoints []string `name:"cdp" help:"CRL Distribution Point URL(s) to embed in the certificate."`
	OCSPURLs              []string `name:"ocsp" help:"OCSP responder URL(s) for Authority Information Access."`
	CAIssuerURLs          []string `name:"ca-issuer" help:"CA Issuer certificate URL(s) for Authority Information Access."`

	IssuerID                string   `name:"iss" help:"ID of the issuing parent certificate."`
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

func (sc *SignCmd) Run(ctx context.Context, svc *service.Service) error {
	certType := sc.Type
	ttl := sc.TTL
	if sc.TemplateID == "" {
		if certType == "" {
			certType = "LEAF"
		}
		if ttl == "" {
			ttl = "8760h"
		}
	}
	var notBefore, notAfter time.Time
	if ttl != "" {
		var err error
		notBefore, notAfter, err = service.ValidityFromTTL(ttl)
		if err != nil {
			return err
		}
	}
	detail, err := svc.SignCSRDetail(ctx, service.SignCSRRequest{
		ID:                      sc.ID,
		Type:                    certType,
		NotBefore:               notBefore,
		NotAfter:                notAfter,
		KeyUsages:               sc.KeyUsages,
		ExtKeyUsages:            sc.ExtKeyUsages,
		PathLen:                 sc.PathLen,
		IssuerID:                sc.IssuerID,
		PermittedDNSDomains:     sc.PermittedDNSDomains,
		ExcludedDNSDomains:      sc.ExcludedDNSDomains,
		PermittedIPRanges:       sc.PermittedIPRanges,
		ExcludedIPRanges:        sc.ExcludedIPRanges,
		PermittedEmailAddresses: sc.PermittedEmailAddresses,
		ExcludedEmailAddresses:  sc.ExcludedEmailAddresses,
		PermittedURIDomains:     sc.PermittedURIDomains,
		ExcludedURIDomains:      sc.ExcludedURIDomains,
		PolicyOIDs:              sc.PolicyOIDs,
		InhibitAnyPolicy:        sc.InhibitAnyPolicy,
		TemplateID:              sc.TemplateID,
		CRLDistributionPoints:   sc.CRLDistributionPoints,
		OCSPURLs:                sc.OCSPURLs,
		CAIssuerURLs:            sc.CAIssuerURLs,
	})
	if err != nil {
		return err
	}

	ui.FromContext(ctx).Success("Certificate created: %s (CSR %s, serial %s, type %s)",
		detail.ID, sc.ID, detail.SerialNumber, detail.Type)
	return nil
}
