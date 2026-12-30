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

package settings

import (
	"context"
	"fmt"

	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
)

type SettingsCmd struct {
	List        ListCmd        `cmd:"" help:"List all effective settings and defaults."`
	Get         GetCmd         `cmd:"" help:"Show one setting value and metadata."`
	Set         SetCmd         `cmd:"" help:"Set a setting value."`
	Delete      DeleteCmd      `cmd:"" help:"Delete a stored setting so it reverts to its default."`
	Definitions DefinitionsCmd `cmd:"" help:"Show the known typed settings catalog."`
}

type ListCmd struct {
	JSON bool `name:"json" short:"j" help:"Output settings in JSON format."`
}

func (c *ListCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	items, err := svc.ListSettingDetails(ctx)
	if err != nil {
		return err
	}
	if c.JSON {
		return p.JSON(items)
	}
	if len(items) == 0 {
		p.Hint("No settings found.")
		return nil
	}
	rows := make([][]ui.Cell, 0, len(items))
	for _, item := range items {
		rows = append(rows, []ui.Cell{
			ui.Plain(item.Key),
			ui.Plain(item.Value),
			ui.Plain(string(item.Type)),
			ui.Plain(fmt.Sprintf("%t", item.IsDefault)),
			ui.Plain(item.Description),
		})
	}
	p.Table(ui.Table{
		Columns: []ui.Column{
			{Header: "Key"},
			{Header: "Value"},
			{Header: "Type"},
			{Header: "Default"},
			{Header: "Description", MaxWidth: 60},
		},
		Rows: rows,
	})
	return nil
}

type GetCmd struct {
	Key  string `arg:"" help:"Setting key."`
	JSON bool   `name:"json" short:"j" help:"Output setting in JSON format."`
}

func (c *GetCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	item, err := svc.GetSettingDetail(ctx, c.Key)
	if err != nil {
		return err
	}
	if c.JSON {
		return p.JSON(item)
	}
	p.KVBlock([]ui.KV{
		{Key: "Key", Value: item.Key},
		{Key: "Value", Value: item.Value},
		{Key: "Type", Value: string(item.Type)},
		{Key: "Default", Value: fmt.Sprintf("%t", item.IsDefault)},
		{Key: "Description", Value: item.Description},
	}, "")
	return nil
}

type SetCmd struct {
	Key   string `arg:"" help:"Setting key."`
	Value string `arg:"" help:"Setting value."`
}

func (c *SetCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	item, err := svc.SetSettingDetail(ctx, c.Key, c.Value)
	if err != nil {
		return err
	}
	p.Success("Setting %s updated to %s", item.Key, item.Value)
	return nil
}

type DeleteCmd struct {
	Key string `arg:"" help:"Setting key to delete."`
}

func (c *DeleteCmd) Run(ctx context.Context, svc *service.Service) error {
	p := ui.FromContext(ctx)
	if err := svc.DeleteSetting(ctx, c.Key); err != nil {
		return err
	}
	p.Success("Setting %s deleted.", c.Key)
	return nil
}

type DefinitionsCmd struct {
	JSON bool `name:"json" short:"j" help:"Output setting definitions in JSON format."`
}

func (c *DefinitionsCmd) Run(ctx context.Context) error {
	p := ui.FromContext(ctx)
	defs := service.SettingDefinitions()
	if c.JSON {
		return p.JSON(defs)
	}
	rows := make([][]ui.Cell, 0, len(defs))
	for _, def := range defs {
		rows = append(rows, []ui.Cell{
			ui.Plain(def.Key),
			ui.Plain(string(def.Type)),
			ui.Plain(def.Default),
			ui.Plain(def.Description),
		})
	}
	p.Table(ui.Table{
		Columns: []ui.Column{
			{Header: "Key"},
			{Header: "Type"},
			{Header: "Default"},
			{Header: "Description", MaxWidth: 60},
		},
		Rows: rows,
	})
	return nil
}
