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

package template

import (
	"context"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/tassok-wasi/pkit/internal/service"
	"github.com/tassok-wasi/pkit/internal/util"
)

type TemplateCmd struct {
	List       ListCmd       `cmd:"" help:"List certificate templates."`
	Get        GetCmd        `cmd:"" help:"Show one certificate template."`
	Create     CreateCmd     `cmd:"" help:"Create a certificate template."`
	Update     UpdateCmd     `cmd:"" help:"Update a certificate template."`
	Delete     DeleteCmd     `cmd:"" help:"Delete a certificate template."`
	BulkDelete BulkDeleteCmd `cmd:"" name:"bulk-delete" help:"Delete multiple certificate templates by ID."`
}

type templateFields struct {
	Name                  string `name:"name" required:"" help:"Template name."`
	Description           string `name:"description" help:"Template description."`
	CertType              string `name:"type" required:"" enum:"CA,INTERMEDIATE,LEAF" help:"Certificate type."`
	KeyAlgorithm          string `name:"key-algorithm" help:"Default key algorithm (default: ed25519)."`
	KeyUsage              string `name:"ku" help:"Default comma-separated key usages."`
	ExtendedKeyUsage      string `name:"eku" help:"Default comma-separated extended key usages."`
	ValidityHours         int64  `name:"validity-hours" required:"" help:"Default validity in hours."`
	PathLength            *int   `name:"path-len" help:"Default path length (omit for unconstrained, 0 for leaf-only)."`
	IsCA                  bool   `name:"is-ca" help:"Deprecated: derived from --type (kept for compatibility)."`
	CommonName            string `name:"common-name" help:"Default subject common name."`
	Organization          string `name:"organization" help:"Default comma-separated organization(s)."`
	OrganizationalUnit    string `name:"organizational-unit" help:"Default comma-separated organizational unit(s)."`
	Locality              string `name:"locality" help:"Default comma-separated locality name(s)."`
	Province              string `name:"province" help:"Default comma-separated province name(s)."`
	Country               string `name:"country" help:"Default comma-separated country code(s)."`
	DNS                   string `name:"dns" help:"Default comma-separated DNS SANs."`
	Email                 string `name:"email" help:"Default comma-separated email SANs."`
	IP                    string `name:"ip" help:"Default comma-separated IP SANs."`
	URI                   string `name:"uri" help:"Default comma-separated URI SANs."`
	CRLDistributionPoints string `name:"cdp" help:"Default comma-separated CRL Distribution Point URLs."`
	OCSPURLs              string `name:"ocsp" help:"Default comma-separated OCSP responder URLs."`
	CAIssuerURLs          string `name:"ca-issuer" help:"Default comma-separated CA Issuer URLs."`
}

func appendTemplateSANs(out []service.SAN, kind, raw string) []service.SAN {
	for _, value := range util.SplitCSV(raw) {
		out = append(out, service.SAN{Kind: kind, Value: value})
	}
	return out
}

func (f templateFields) request() service.CertificateTemplateRequest {
	var sans []service.SAN
	sans = appendTemplateSANs(sans, "DNS", f.DNS)
	sans = appendTemplateSANs(sans, "EMAIL", f.Email)
	sans = appendTemplateSANs(sans, "IP", f.IP)
	sans = appendTemplateSANs(sans, "URI", f.URI)
	return service.CertificateTemplateRequest{
		Name:                  f.Name,
		Description:           f.Description,
		CertType:              f.CertType,
		KeyAlgorithm:          f.KeyAlgorithm,
		KeyUsage:              f.KeyUsage,
		ExtendedKeyUsage:      f.ExtendedKeyUsage,
		ValidityHours:         f.ValidityHours,
		PathLength:            f.PathLength,
		IsCA:                  f.IsCA,
		CommonName:            f.CommonName,
		Organization:          f.Organization,
		OrganizationalUnit:    f.OrganizationalUnit,
		Locality:              f.Locality,
		Province:              f.Province,
		Country:               f.Country,
		CRLDistributionPoints: f.CRLDistributionPoints,
		OCSPURLs:              f.OCSPURLs,
		CAIssuerURLs:          f.CAIssuerURLs,
		SANs:                  sans,
	}
}

type ListCmd struct{}

func (c *ListCmd) Run(ctx context.Context, svc *service.Service) error {
	items, err := svc.ListCertificateTemplateDetails(ctx)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		fmt.Println("No certificate templates found.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 4, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tTYPE\tKEY ALGORITHM\tVALIDITY HOURS\tPATH LEN\tCREATED AT")
	fmt.Fprintln(w, "--\t----\t----\t-------------\t--------------\t--------\t----------")
	for _, item := range items {
		pathLen := "unconstrained"
		if item.PathLength != nil {
			pathLen = fmt.Sprintf("%d", *item.PathLength)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
			item.ID, item.Name, item.CertType, item.KeyAlgorithm,
			item.ValidityHours, pathLen, item.CreatedAt.Format("2006-01-02 15:04:05"))
	}
	return w.Flush()
}

type GetCmd struct {
	ID string `arg:"" help:"Template ID."`
}

func (c *GetCmd) Run(ctx context.Context, svc *service.Service) error {
	item, err := svc.GetCertificateTemplateDetail(ctx, c.ID)
	if err != nil {
		return err
	}
	pathLen := "unconstrained"
	if item.PathLength != nil {
		pathLen = fmt.Sprintf("%d", *item.PathLength)
	}
	fmt.Printf("ID:               %s\nName:             %s\nDescription:      %s\nType:             %s\nKey algorithm:    %s\nKey usage:        %s\nExtended usage:   %s\nValidity hours:   %d\nPath length:      %s\nIs CA:            %t\nCommon name:      %s\nOrganization:     %s\nOrg unit:         %s\nLocality:         %s\nProvince:         %s\nCountry:          %s\n",
		item.ID, item.Name, item.Description, item.CertType, item.KeyAlgorithm,
		item.KeyUsage, item.ExtendedKeyUsage, item.ValidityHours, pathLen, item.IsCA,
		item.CommonName, item.Organization, item.OrganizationalUnit, item.Locality, item.Province, item.Country)
	for _, san := range item.SANs {
		fmt.Printf("SAN:              %s: %s\n", san.Kind, san.Value)
	}
	return nil
}

type CreateCmd struct {
	templateFields
}

func (c *CreateCmd) Run(ctx context.Context, svc *service.Service) error {
	item, err := svc.CreateCertificateTemplateDetail(ctx, c.request())
	if err != nil {
		return err
	}
	fmt.Printf("Certificate template created: %s (%s)\n", item.ID, item.Name)
	return nil
}

type UpdateCmd struct {
	ID string `arg:"" help:"Template ID to update."`
	templateFields
}

func (c *UpdateCmd) Run(ctx context.Context, svc *service.Service) error {
	item, err := svc.UpdateCertificateTemplateDetail(ctx, c.ID, c.request())
	if err != nil {
		return err
	}
	fmt.Printf("Certificate template updated: %s (%s)\n", item.ID, item.Name)
	return nil
}

type DeleteCmd struct {
	ID string `arg:"" help:"Template ID to delete."`
}

func (c *DeleteCmd) Run(ctx context.Context, svc *service.Service) error {
	if err := svc.DeleteCertificateTemplate(ctx, c.ID); err != nil {
		return err
	}
	fmt.Printf("Certificate template %s deleted.\n", c.ID)
	return nil
}

type BulkDeleteCmd struct {
	IDs []string `arg:"" help:"IDs of the certificate templates to delete."`
}

func (c *BulkDeleteCmd) Run(ctx context.Context, svc *service.Service) error {
	result, err := svc.BulkDeleteCertificateTemplates(ctx, service.BulkRequest{IDs: c.IDs})
	if err != nil {
		return err
	}
	for _, item := range result.Items {
		if item.Status == service.BulkStatusSucceeded {
			fmt.Printf("delete %s (%s)\n", item.ID, item.Name)
		} else {
			fmt.Printf("delete %s (%s) failed: %s\n", item.ID, item.Name, item.Message)
		}
	}
	fmt.Printf("Bulk complete: %d succeeded, %d failed.\n", result.Succeeded, result.Failed)
	return nil
}
