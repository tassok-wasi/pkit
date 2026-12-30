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

package cli

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/alecthomas/kong"
	"github.com/tassok-wasi/pkit/internal/cli/ui"
)

// StyledHelp prints kong's default help with muted, consistent styling.
func StyledHelp(options kong.HelpOptions, ctx *kong.Context) error {
	out := ctx.Kong.Stdout
	var buf bytes.Buffer
	ctx.Kong.Stdout = &buf
	err := kong.DefaultHelpPrinter(options, ctx)
	ctx.Kong.Stdout = out
	if err != nil {
		return err
	}
	writeStyledHelp(out, buf.String())
	return nil
}

func writeStyledHelp(w io.Writer, text string) {
	p := ui.New(w)
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		switch {
		case line == "":
			fmt.Fprintln(w)
		case strings.HasPrefix(line, "Usage:"):
			fmt.Fprintln(w, p.StyleText(line, ui.Header))
		case isHelpHeading(line):
			fmt.Fprintln(w, p.StyleText(line, ui.Header))
		case strings.HasPrefix(line, "  "):
			prefix, desc := splitHelpRow(line)
			if desc == "" {
				fmt.Fprintln(w, p.StyleText(prefix, ui.Accent))
			} else {
				fmt.Fprintf(w, "%s  %s\n", p.StyleText(prefix, ui.Accent), desc)
			}
		default:
			fmt.Fprintln(w, line)
		}
	}
}

func isHelpHeading(line string) bool {
	if strings.HasPrefix(line, " ") {
		return false
	}
	return strings.HasSuffix(line, ":")
}

func splitHelpRow(line string) (prefix, desc string) {
	trimmed := strings.TrimRight(line, " ")
	start := len(trimmed) - len(strings.TrimLeft(trimmed, " "))
	for i := start; i+1 < len(trimmed); i++ {
		if trimmed[i] == ' ' && trimmed[i+1] == ' ' {
			return trimmed[:i], strings.TrimLeft(trimmed[i:], " ")
		}
	}
	return trimmed, ""
}
