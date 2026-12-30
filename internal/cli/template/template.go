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

	"github.com/tassok-wasi/pkit/internal/cli/ui"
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
	Name                    string `name:"name" required:"" help:"Template name."`
	Description             string `name:"description" help:"Template description."`
	CertType                string `name:"type" required:"" enum:"CA,INTERMEDIATE,LEAF" help:"Certificate type."`
	KeyAlgorithm            string `name:"key-algorithm" help:"Default key algorithm (default: ed25519)."`
	KeyUsage                string `name:"ku" help:"Default comma-separated key usages."`
	ExtendedKeyUsage        string `name:"eku" help:"Default comma-separated extended key usages."`
	ValidityHours           int64  `name:"validity-hours" required:"" help:"Default validity in hours."`
	PathLength              *int   `name:"path-len" help:"Default path length (omit for unconstrained, 0 for leaf-only)."`
	IsCA                    bool   `name:"is-ca" help:"Deprecated: derived from --type (kept for compatibility)."`
	CommonName              string `name:"common-name" help:"Default subject common name."`
	Organization            string `name:"organization" help:"Default comma-separated organization(s)."`
	OrganizationalUnit      string `name:"organizational-unit" help:"Default comma-separated organizational unit(s)."`
	Locality                string `name:"locality" help:"Default comma-separated locality name(s)."`
	Province                string `name:"province" help:"Default comma-separated province name(s)."`
	Country                 string `name:"country" help:"Default comma-separated country code(s)."`
	DNS                     string `name:"dns" help:"Default comma-separated DNS SANs."`
	Email                   string `name:"email" help:"Default comma-separated email SANs."`
	IP                      string `name:"ip" help:"Default comma-separated IP SANs."`
	URI                     string `name:"uri" help:"Default comma-separated URI SANs."`
	CRLDistributionPoints   string `name:"cdp" help:"Default comma-separated CRL Distribution Point URLs."`
	OCSPURLs                string `name:"ocsp" help:"Default comma-separated OCSP responder URLs."`
	CAIssuerURLs            string `name:"ca-issuer" help:"Default comma-separated CA Issuer URLs."`
	PermittedDNSDomains     string `name:"permitted-dns" help:"Permitted comma-separated DNS name constraints."`
	ExcludedDNSDomains      string `name:"excluded-dns" help:"Excluded comma-separated DNS name constraints."`
	PermittedIPRanges       string `name:"permitted-ip" help:"Permitted comma-separated IP/CIDR name constraints."`
	ExcludedIPRanges        string `name:"excluded-ip" help:"Excluded comma-separated IP/CIDR name constraints."`
	PermittedEmailAddresses string `name:"permitted-email" help:"Permitted comma-separated email name constraints."`
	ExcludedEmailAddresses  string `name:"excluded-email" help:"Excluded comma-separated email name constraints."`
	PermittedURIDomains     string `name:"permitted-uri" help:"Permitted comma-separated URI domain name constraints."`
	ExcludedURIDomains      string `name:"excluded-uri" help:"Excluded comma-separated URI domain name constraints."`
	PolicyOIDs              string `name:"policy-oid" help:"Comma-separated certificate policy OIDs."`
	InhibitAnyPolicy        *int   `name:"inhibit-any-policy" help:"inhibitAnyPolicy value for a CA template."`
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
		Name:                    f.Name,
		Description:             f.Description,
		CertType:                f.CertType,
		KeyAlgorithm:            f.KeyAlgorithm,
		KeyUsage:                f.KeyUsage,
		ExtendedKeyUsage:        f.ExtendedKeyUsage,
		ValidityHours:           f.ValidityHours,
		PathLength:              f.PathLength,
		IsCA:                    f.IsCA,
		CommonName:              f.CommonName,
		Organization:            f.Organization,
		OrganizationalUnit:      f.OrganizationalUnit,
		Locality:                f.Locality,
		Province:                f.Province,
		Country:                 f.Country,
		CRLDistributionPoints:   f.CRLDistributionPoints,
		OCSPURLs:                f.OCSPURLs,
		CAIssuerURLs:            f.CAIssuerURLs,
		PermittedDNSDomains:     f.PermittedDNSDomains,
		ExcludedDNSDomains:      f.ExcludedDNSDomains,
		PermittedIPRanges:       f.PermittedIPRanges,
		ExcludedIPRanges:        f.ExcludedIPRanges,
		PermittedEmailAddresses: f.PermittedEmailAddresses,
		ExcludedEmailAddresses:  f.ExcludedEmailAddresses,
		PermittedURIDomains:     f.PermittedURIDomains,
		ExcludedURIDomains:      f.ExcludedURIDomains,
		PolicyOIDs:              f.PolicyOIDs,
		InhibitAnyPolicy:        f.InhibitAnyPolicy,
		SANs:                    sans,
	}
}

type ListCmd struct {
	JSON bool `name:"json" short:"j" help:"Output templates in JSON format."`
}

func (c *ListCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	items, err := svc.ListCertificateTemplateDetails(ctx)
	if err != nil {
		return err
	}
	if c.JSON {
		return p.JSON(items)
	}
	if len(items) == 0 {
		p.Hint("No certificate templates found.")
		return nil
	}
	rows := make([][]ui.Cell, 0, len(items))
	for _, item := range items {
		pathLen := "unconstrained"
		if item.PathLength != nil {
			pathLen = fmt.Sprintf("%d", *item.PathLength)
		}
		rows = append(rows, []ui.Cell{
			ui.Plain(item.ID),
			ui.Plain(item.Name),
			ui.Styled(item.CertType, ui.CertTypeStyle(item.CertType)),
			ui.Plain(item.KeyAlgorithm),
			ui.Plain(fmt.Sprintf("%d", item.ValidityHours)),
			ui.Plain(pathLen),
			ui.Plain(ui.FormatTime(item.CreatedAt)),
		})
	}
	p.Table(ui.Table{
		Columns: []ui.Column{
			{Header: "ID"},
			{Header: "Name", MaxWidth: 30},
			{Header: "Type"},
			{Header: "Key Algorithm"},
			{Header: "Validity Hours", Align: ui.AlignRight},
			{Header: "Path Len"},
			{Header: "Created At"},
		},
		Rows: rows,
	})
	return nil
}

type GetCmd struct {
	ID   string `arg:"" help:"Template ID."`
	JSON bool   `name:"json" short:"j" help:"Output template in JSON format."`
}

func (c *GetCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	item, err := svc.GetCertificateTemplateDetail(ctx, c.ID)
	if err != nil {
		return err
	}
	if c.JSON {
		return p.JSON(item)
	}
	pathLen := "unconstrained"
	if item.PathLength != nil {
		pathLen = fmt.Sprintf("%d", *item.PathLength)
	}
	pairs := []ui.KV{
		{Key: "ID", Value: item.ID},
		{Key: "Name", Value: item.Name},
		{Key: "Description", Value: item.Description},
		{Key: "Type", Value: item.CertType, ValueStyle: ui.CertTypeStyle(item.CertType)},
		{Key: "Key algorithm", Value: item.KeyAlgorithm},
		{Key: "Key usage", Value: item.KeyUsage},
		{Key: "Extended usage", Value: item.ExtendedKeyUsage},
		{Key: "Validity hours", Value: fmt.Sprintf("%d", item.ValidityHours)},
		{Key: "Path length", Value: pathLen},
		{Key: "Is CA", Value: fmt.Sprintf("%t", item.IsCA)},
		{Key: "Common name", Value: item.CommonName},
		{Key: "Organization", Value: item.Organization},
		{Key: "Org unit", Value: item.OrganizationalUnit},
		{Key: "Locality", Value: item.Locality},
		{Key: "Province", Value: item.Province},
		{Key: "Country", Value: item.Country},
		{Key: "Permitted DNS", Value: item.PermittedDNSDomains},
		{Key: "Excluded DNS", Value: item.ExcludedDNSDomains},
		{Key: "Permitted IP", Value: item.PermittedIPRanges},
		{Key: "Excluded IP", Value: item.ExcludedIPRanges},
		{Key: "Permitted email", Value: item.PermittedEmailAddresses},
		{Key: "Excluded email", Value: item.ExcludedEmailAddresses},
		{Key: "Permitted URI", Value: item.PermittedURIDomains},
		{Key: "Excluded URI", Value: item.ExcludedURIDomains},
		{Key: "Policy OIDs", Value: item.PolicyOIDs},
	}
	for _, san := range item.SANs {
		pairs = append(pairs, ui.KV{Key: fmt.Sprintf("SAN (%s)", san.Kind), Value: san.Value})
	}
	p.KVBlock(pairs, "")
	return nil
}

type CreateCmd struct {
	templateFields
}

func (c *CreateCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	item, err := svc.CreateCertificateTemplateDetail(ctx, c.request())
	if err != nil {
		return err
	}
	p.Success("Certificate template created: %s (%s)", item.ID, item.Name)
	return nil
}

type UpdateCmd struct {
	ID string `arg:"" help:"Template ID to update."`
	templateFields
}

func (c *UpdateCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	item, err := svc.UpdateCertificateTemplateDetail(ctx, c.ID, c.request())
	if err != nil {
		return err
	}
	p.Success("Certificate template updated: %s (%s)", item.ID, item.Name)
	return nil
}

type DeleteCmd struct {
	ID  string `arg:"" help:"Template ID to delete."`
	Yes bool   `name:"yes" short:"y" help:"Skip confirmation prompt."`
}

func (c *DeleteCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	confirmed, err := ui.Confirm(ctx, fmt.Sprintf("Delete certificate template %s?", c.ID), c.Yes)
	if err != nil {
		return err
	}
	if !confirmed {
		return nil
	}
	if err := svc.DeleteCertificateTemplate(ctx, c.ID); err != nil {
		return err
	}
	p.Success("Certificate template %s deleted.", c.ID)
	return nil
}

type BulkDeleteCmd struct {
	IDs []string `arg:"" help:"IDs of the certificate templates to delete."`
	Yes bool     `name:"yes" short:"y" help:"Skip confirmation prompt."`
}

func (c *BulkDeleteCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	confirmed, err := ui.Confirm(ctx, fmt.Sprintf("Delete %d certificate template(s)?", len(c.IDs)), c.Yes)
	if err != nil {
		return err
	}
	if !confirmed {
		return nil
	}
	result, err := svc.BulkDeleteCertificateTemplates(ctx, service.BulkRequest{IDs: c.IDs})
	if err != nil {
		return err
	}
	for _, item := range result.Items {
		if item.Status == service.BulkStatusSucceeded {
			p.Success("delete %s (%s)", item.ID, item.Name)
		} else {
			p.Error("delete %s (%s) failed: %s", item.ID, item.Name, item.Message)
		}
	}
	if result.Failed > 0 {
		p.Warn("Bulk complete: %d succeeded, %d failed.", result.Succeeded, result.Failed)
	} else {
		p.Success("Bulk complete: %d succeeded, %d failed.", result.Succeeded, result.Failed)
	}
	return nil
}
