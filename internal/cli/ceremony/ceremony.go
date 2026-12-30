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

package ceremony

import (
	"context"
	"crypto/x509/pkix"
	"fmt"
	"net"
	"net/url"
	"os"
	"time"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/crypto"
	pkgexport "github.com/tassok-wasi/pkit/internal/export"
	"github.com/tassok-wasi/pkit/internal/pki"
	"github.com/tassok-wasi/pkit/internal/service"
)

// CeremonyCmd groups offline CA ceremony commands for air-gapped root signing.
type CeremonyCmd struct {
	Request RequestCmd `cmd:"" help:"Generate a certificate request (CSR) for transfer to an offline CA."`
	Sign    SignCmd    `cmd:"" help:"Sign a CSR file on the offline CA and write the issued certificate PEM."`
	Accept  AcceptCmd  `cmd:"" help:"Accept an issued certificate (or bundle) and bind it to a local key."`
}

type RequestCmd struct {
	CommonName         string   `name:"cn" required:"" help:"Common Name (CN) of the requested certificate subject."`
	Country            []string `name:"c" help:"Country (C) code(s) for the certificate subject."`
	Organization       []string `name:"org" help:"Organization (O) name(s) for the certificate subject."`
	OrganizationalUnit []string `name:"ou" help:"Organizational Unit (OU) name(s) for the certificate subject."`
	Locality           []string `name:"locality" help:"Locality or city (L) name(s) for the certificate subject."`
	Province           []string `name:"st" help:"State or province (ST) name(s) for the certificate subject."`
	DNSNames           []string `name:"dns" help:"DNS Subject Alternative Names."`
	EmailAddresses     []string `name:"email" help:"Email Subject Alternative Names."`
	IPAddresses        []string `name:"ip" help:"IP address Subject Alternative Names."`
	URIs               []string `name:"uri" help:"URI Subject Alternative Names."`
	KeyID              string   `name:"kid" short:"k" help:"Existing local key pair ID; a new key is generated when omitted."`
	KeyType            string   `name:"key-type" help:"Algorithm for a newly generated key pair."`
	Out                string   `name:"out" short:"o" type:"path" help:"Output CSR file path (default: <common_name>_ceremony.csr)."`
}

func (c *RequestCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	ips, err := crypto.ToNetIPs(c.IPAddresses)
	if err != nil {
		return err
	}
	urls, err := crypto.ToURLs(c.URIs)
	if err != nil {
		return err
	}
	detail, err := svc.GenerateCSRDetail(ctx, service.GenerateCSRRequest{
		Subject: pkix.Name{
			Country:            c.Country,
			Organization:       c.Organization,
			OrganizationalUnit: c.OrganizationalUnit,
			Locality:           c.Locality,
			Province:           c.Province,
			CommonName:         c.CommonName,
		},
		SANs:    pkiSANs(c.DNSNames, c.EmailAddresses, ips, urls),
		KeyID:   c.KeyID,
		KeyType: c.KeyType,
	})
	if err != nil {
		return err
	}
	artifact, err := svc.RenderCSR(ctx, service.ExportRequest{ID: detail.ID, Format: "pem"})
	if err != nil {
		return err
	}
	outPath, err := pkgexport.ResolvePath(c.Out, artifact.Filename)
	if err != nil {
		return err
	}
	if err := pkgexport.Write(outPath, artifact); err != nil {
		return err
	}
	svc.RecordExport(ctx, service.AuditEntityCSR, detail.ID, artifact.Format)
	p.Success("Ceremony CSR created: %s (key %s)", detail.ID, detail.KeyID)
	p.Success("CSR written to: %s", outPath)
	p.Hint("Transfer this CSR to the offline CA and run: pkit ceremony sign %s --iss <ca-id> --out issued.pem", outPath)
	return nil
}

type SignCmd struct {
	CSRPath               string   `arg:"" type:"path" help:"Path to the CSR PEM file from the subordinate."`
	IssuerID              string   `name:"iss" required:"" help:"ID of the issuing CA certificate in the offline keystore."`
	Type                  string   `name:"type" help:"Certificate type to issue (default: LEAF unless a template supplies it)."`
	TTL                   string   `name:"ttl" help:"Validity duration (default: template value or 8760h)."`
	KeyUsages             []string `name:"ku" enum:"digital-signature,content-commitment,key-encipherment,data-encipherment,key-agreement,cert-sign,crl-sign,encipher-only,decipher-only" help:"Key usage extensions."`
	ExtKeyUsages          []string `name:"eku" enum:"any,server-auth,client-auth,code-signing,email-protection,time-stamping,ocsp-signing" help:"Extended key usage extensions."`
	PathLen               *int     `name:"path-len" help:"Maximum path length for a CA certificate (0 for leaf-only)."`
	CRLDistributionPoints []string `name:"cdp" help:"CRL Distribution Point URL(s)."`
	OCSPURLs              []string `name:"ocsp" help:"OCSP responder URL(s)."`
	CAIssuerURLs          []string `name:"ca-issuer" help:"CA Issuer URL(s)."`
	TemplateID            string   `name:"template" help:"Certificate template ID to apply."`
	Out                   string   `name:"out" short:"o" type:"path" help:"Output certificate PEM path (default: <common_name>_cert.pem)."`
}

func (c *SignCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	data, err := os.ReadFile(c.CSRPath)
	if err != nil {
		return fmt.Errorf("read CSR file: %w", err)
	}
	imported, err := svc.ImportCSR(ctx, string(data))
	if err != nil {
		return err
	}
	certType := c.Type
	ttl := c.TTL
	if c.TemplateID == "" {
		if certType == "" {
			certType = "LEAF"
		}
		if ttl == "" {
			ttl = "8760h"
		}
	}
	var notBefore, notAfter time.Time
	if ttl != "" {
		notBefore, notAfter, err = service.ValidityFromTTL(ttl)
		if err != nil {
			return err
		}
	}
	detail, err := svc.SignCSRDetail(ctx, service.SignCSRRequest{
		ID:                    imported.ID,
		Type:                  certType,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsages:             c.KeyUsages,
		ExtKeyUsages:          c.ExtKeyUsages,
		PathLen:               c.PathLen,
		IssuerID:              c.IssuerID,
		TemplateID:            c.TemplateID,
		CRLDistributionPoints: c.CRLDistributionPoints,
		OCSPURLs:              c.OCSPURLs,
		CAIssuerURLs:          c.CAIssuerURLs,
	})
	if err != nil {
		return err
	}
	artifact, err := svc.RenderCertificate(ctx, service.ExportRequest{ID: detail.ID, Format: "pem"})
	if err != nil {
		return err
	}
	outPath, err := pkgexport.ResolvePath(c.Out, artifact.Filename)
	if err != nil {
		return err
	}
	if err := pkgexport.Write(outPath, artifact); err != nil {
		return err
	}
	svc.RecordExport(ctx, service.AuditEntityCertificate, detail.ID, artifact.Format)
	p.Success("Certificate issued: %s (CSR %s, serial %s)", detail.ID, imported.ID, detail.SerialNumber)
	p.Success("Certificate written to: %s", outPath)
	p.Hint("Transfer the certificate back and run: pkit ceremony accept %s --kid <key-id>", outPath)
	return nil
}

type AcceptCmd struct {
	Path       string `arg:"" type:"path" help:"Path to the issued certificate PEM, chain, PKCS#7, or PKCS#12 file."`
	KeyID      string `name:"kid" short:"k" help:"Local key pair ID that the leaf certificate must match."`
	IssuerID   string `name:"iss" help:"Issuer certificate ID (auto-detected when omitted)."`
	Passphrase string `name:"passphrase" help:"Passphrase for a PKCS#12 or encrypted private key bundle."`
	ImportKey  bool   `name:"import-key" help:"Also import the private key contained in the bundle."`
	KeyName    string `name:"key-name" help:"Name for an imported private key."`
}

func (c *AcceptCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	data, err := os.ReadFile(c.Path)
	if err != nil {
		return fmt.Errorf("read certificate file: %w", err)
	}
	result, err := svc.ImportCertificateBundle(ctx, service.ImportBundleRequest{
		Data:             data,
		Passphrase:       c.Passphrase,
		KeyID:            c.KeyID,
		IssuerID:         c.IssuerID,
		ImportPrivateKey: c.ImportKey,
		KeyName:          c.KeyName,
	})
	if err != nil {
		return err
	}
	p.Success("Certificate bundle accepted: %d imported, %d already present.", result.Imported, result.Skipped)
	if result.ImportedKey {
		p.Success("Private key imported: %s", result.KeyID)
	}
	for _, cert := range result.Certificates {
		p.Info("%s  %s  (%s, serial %s)", cert.ID, cert.CommonName, cert.Type, cert.SerialNumber)
	}
	return nil
}

func pkiSANs(dns, emails []string, ips []net.IP, uris []*url.URL) pki.SANs {
	return pki.SANs{DNSNames: dns, EmailAddresses: emails, IPAddresses: ips, URIs: uris}
}
