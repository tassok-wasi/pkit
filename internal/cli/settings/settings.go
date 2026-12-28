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
	"os"
	"text/tabwriter"

	"github.com/tassok-wasi/pkit/internal/service"
)

type SettingsCmd struct {
	List        ListCmd        `cmd:"" help:"List all effective settings and defaults."`
	Get         GetCmd         `cmd:"" help:"Show one setting value and metadata."`
	Set         SetCmd         `cmd:"" help:"Set a setting value."`
	Delete      DeleteCmd      `cmd:"" help:"Delete a stored setting so it reverts to its default."`
	Definitions DefinitionsCmd `cmd:"" help:"Show the known typed settings catalog."`
}

type ListCmd struct{}

func (c *ListCmd) Run(ctx context.Context, svc *service.Service) error {
	items, err := svc.ListSettingDetails(ctx)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		fmt.Println("No settings found.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 4, ' ', 0)
	fmt.Fprintln(w, "KEY\tVALUE\tTYPE\tDEFAULT\tDESCRIPTION")
	fmt.Fprintln(w, "---\t-----\t----\t-------\t-----------")
	for _, item := range items {
		fmt.Fprintf(w, "%s\t%s\t%s\t%t\t%s\n",
			item.Key, item.Value, item.Type, item.IsDefault, item.Description)
	}
	return w.Flush()
}

type GetCmd struct {
	Key string `arg:"" help:"Setting key."`
}

func (c *GetCmd) Run(ctx context.Context, svc *service.Service) error {
	item, err := svc.GetSettingDetail(ctx, c.Key)
	if err != nil {
		return err
	}
	fmt.Printf("Key:         %s\nValue:       %s\nType:        %s\nDefault:     %t\nDescription: %s\n",
		item.Key, item.Value, item.Type, item.IsDefault, item.Description)
	return nil
}

type SetCmd struct {
	Key   string `arg:"" help:"Setting key."`
	Value string `arg:"" help:"Setting value."`
}

func (c *SetCmd) Run(ctx context.Context, svc *service.Service) error {
	item, err := svc.SetSettingDetail(ctx, c.Key, c.Value)
	if err != nil {
		return err
	}
	fmt.Printf("Setting %s updated to %s\n", item.Key, item.Value)
	return nil
}

type DeleteCmd struct {
	Key string `arg:"" help:"Setting key to delete."`
}

func (c *DeleteCmd) Run(ctx context.Context, svc *service.Service) error {
	if err := svc.DeleteSetting(ctx, c.Key); err != nil {
		return err
	}
	fmt.Printf("Setting %s deleted.\n", c.Key)
	return nil
}

type DefinitionsCmd struct{}

func (c *DefinitionsCmd) Run() error {
	defs := service.SettingDefinitions()
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 4, ' ', 0)
	fmt.Fprintln(w, "KEY\tTYPE\tDEFAULT\tDESCRIPTION")
	fmt.Fprintln(w, "---\t----\t-------\t-----------")
	for _, def := range defs {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", def.Key, def.Type, def.Default, def.Description)
	}
	return w.Flush()
}
