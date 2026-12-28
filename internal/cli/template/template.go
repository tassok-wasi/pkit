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
)

type TemplateCmd struct {
	List   ListCmd   `cmd:"" help:"List certificate templates."`
	Get    GetCmd    `cmd:"" help:"Show one certificate template."`
	Create CreateCmd `cmd:"" help:"Create a certificate template."`
	Update UpdateCmd `cmd:"" help:"Update a certificate template."`
	Delete DeleteCmd `cmd:"" help:"Delete a certificate template."`
}

type templateFields struct {
	Name             string `name:"name" required:"" help:"Template name."`
	Description      string `name:"description" help:"Template description."`
	CertType         string `name:"type" required:"" enum:"CA,INTERMEDIATE,LEAF" help:"Certificate type."`
	KeyAlgorithm     string `name:"key-algorithm" help:"Default key algorithm (default: ed25519)."`
	KeyUsage         string `name:"ku" help:"Default comma-separated key usages."`
	ExtendedKeyUsage string `name:"eku" help:"Default comma-separated extended key usages."`
	ValidityHours    int64  `name:"validity-hours" required:"" help:"Default validity in hours."`
	PathLength       *int   `name:"path-len" help:"Default path length (omit for unconstrained, 0 for leaf-only)."`
	IsCA             bool   `name:"is-ca" help:"Whether certificates from this template are CA certificates."`
}

func (f templateFields) request() service.CertificateTemplateRequest {
	return service.CertificateTemplateRequest{
		Name:             f.Name,
		Description:      f.Description,
		CertType:         f.CertType,
		KeyAlgorithm:     f.KeyAlgorithm,
		KeyUsage:         f.KeyUsage,
		ExtendedKeyUsage: f.ExtendedKeyUsage,
		ValidityHours:    f.ValidityHours,
		PathLength:       f.PathLength,
		IsCA:             f.IsCA,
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
	fmt.Printf("ID:               %s\nName:             %s\nDescription:      %s\nType:             %s\nKey algorithm:    %s\nKey usage:        %s\nExtended usage:   %s\nValidity hours:   %d\nPath length:      %s\nIs CA:            %t\n",
		item.ID, item.Name, item.Description, item.CertType, item.KeyAlgorithm,
		item.KeyUsage, item.ExtendedKeyUsage, item.ValidityHours, pathLen, item.IsCA)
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
