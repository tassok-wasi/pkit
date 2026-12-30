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
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/alecthomas/kong"
	"github.com/tassok-wasi/pkit/internal/cli/ui"
)

type CompletionCmd struct {
	Shell string `arg:"" enum:"bash,zsh,fish" help:"Shell to generate completion script for."`
}

func (c *CompletionCmd) Run(ctx context.Context) error {
	parser, err := kong.New(&CLI{},
		kong.Name("pkit"),
		kong.Description("A complete internal PKI lifecycle management toolkit."),
		kong.ConfigureHelp(kong.HelpOptions{NoExpandSubcommands: true}),
	)
	if err != nil {
		return err
	}
	root := parser.Model.Node
	var script string
	switch c.Shell {
	case "bash":
		script = generateBashCompletion(root)
	case "zsh":
		script = generateZshCompletion(root)
	case "fish":
		script = generateFishCompletion(root)
	default:
		return fmt.Errorf("unsupported shell %q", c.Shell)
	}
	_, err = fmt.Fprint(ui.FromContext(ctx).Writer(), script)
	return err
}

func visibleChildren(node *kong.Node) []*kong.Node {
	children := make([]*kong.Node, 0, len(node.Children))
	for _, child := range node.Children {
		if child.Hidden || child.Type != kong.CommandNode {
			continue
		}
		children = append(children, child)
	}
	sort.Slice(children, func(i, j int) bool { return children[i].Name < children[j].Name })
	return children
}

func childNames(node *kong.Node) string {
	names := make([]string, 0, len(node.Children))
	for _, child := range visibleChildren(node) {
		names = append(names, child.Name)
	}
	return strings.Join(names, " ")
}

func flagNames(node *kong.Node) []string {
	out := make([]string, 0, len(node.Flags))
	for _, flag := range node.Flags {
		if flag.Hidden {
			continue
		}
		for _, name := range strings.Split(flag.Name, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if len(name) == 1 {
				out = append(out, "-"+name)
			} else {
				out = append(out, "--"+name)
			}
		}
	}
	sort.Strings(out)
	return out
}

func generateBashCompletion(root *kong.Node) string {
	var b strings.Builder
	b.WriteString("# bash completion for pkit\n")
	b.WriteString("_pkit_completions() {\n")
	b.WriteString("  local cur=\"${COMP_WORDS[COMP_CWORD]}\"\n")
	b.WriteString("  local depth=$((COMP_CWORD - 1))\n")
	b.WriteString("  local words=()\n")
	b.WriteString("  local i\n")
	b.WriteString("  for ((i=1; i<COMP_CWORD; i++)); do\n")
	b.WriteString("    case \"${COMP_WORDS[i]}\" in\n")
	b.WriteString("      -*) ;;\n")
	b.WriteString("      *) words+=(\"${COMP_WORDS[i]}\") ;;\n")
	b.WriteString("    esac\n")
	b.WriteString("  done\n")
	b.WriteString("  local key=\"${words[*]}\"\n")
	b.WriteString("  COMPREPLY=()\n")
	b.WriteString("  case \"$key\" in\n")
	b.WriteString("    \"\")\n")
	if names := childNames(root); names != "" {
		fmt.Fprintf(&b, "      COMPREPLY=( $(compgen -W %q -- \"$cur\") )\n", names)
	}
	b.WriteString("      return ;;\n")
	writeBashCase(&b, root, "", 0)
	b.WriteString("  esac\n")
	b.WriteString("}\n")
	b.WriteString("complete -F _pkit_completions pkit\n")
	return b.String()
}

func writeBashCase(b *strings.Builder, node *kong.Node, prefix string, depth int) {
	if prefix != "" {
		fmt.Fprintf(b, "    %q)\n", prefix)
		words := childNames(node)
		if words != "" {
			fmt.Fprintf(b, "      COMPREPLY=( $(compgen -W %q -- \"$cur\") )\n", words)
		}
		if flags := flagNames(node); len(flags) > 0 {
			fmt.Fprintf(b, "      if [[ \"$cur\" == -* ]]; then COMPREPLY=( $(compgen -W %q -- \"$cur\") ); return; fi\n", strings.Join(flags, " "))
		}
		b.WriteString("      return ;;\n")
	}
	for _, child := range visibleChildren(node) {
		path := child.Name
		if prefix != "" {
			path = prefix + " " + child.Name
		}
		writeBashCase(b, child, path, depth+1)
	}
}

func generateZshCompletion(root *kong.Node) string {
	var b strings.Builder
	b.WriteString("#compdef pkit\n\n")
	b.WriteString("_pkit() {\n")
	b.WriteString("  local -a commands\n")
	b.WriteString("  commands=(\n")
	for _, child := range visibleChildren(root) {
		fmt.Fprintf(&b, "    %q\n", child.Name+":"+escapeZshDesc(child.Help))
	}
	b.WriteString("  )\n")
	b.WriteString("  if (( CURRENT == 2 )); then\n")
	b.WriteString("    _describe 'command' commands\n")
	b.WriteString("    return\n")
	b.WriteString("  fi\n")
	b.WriteString("  case \"$words[2]\" in\n")
	for _, child := range visibleChildren(root) {
		subs := visibleChildren(child)
		if len(subs) == 0 {
			continue
		}
		fmt.Fprintf(&b, "    %s)\n", child.Name)
		b.WriteString("      local -a subcommands\n      subcommands=(\n")
		for _, sub := range subs {
			fmt.Fprintf(&b, "        %q\n", sub.Name+":"+escapeZshDesc(sub.Help))
		}
		b.WriteString("      )\n      _describe 'subcommand' subcommands\n      ;;\n")
	}
	b.WriteString("  esac\n")
	b.WriteString("}\n\n_pkit \"$@\"\n")
	return b.String()
}

func escapeZshDesc(s string) string {
	s = strings.ReplaceAll(s, ":", "\\:")
	return strings.ReplaceAll(s, "'", "")
}

func fishEscape(s string) string {
	s = strings.ReplaceAll(s, "'", "\\'")
	return s
}

func generateFishCompletion(root *kong.Node) string {
	var b strings.Builder
	b.WriteString("# fish completion for pkit\n")
	b.WriteString("complete -c pkit -f\n")
	for _, child := range visibleChildren(root) {
		fmt.Fprintf(&b, "complete -c pkit -n '__fish_use_subcommand' -a %q -d %q\n", child.Name, fishEscape(child.Help))
		for _, sub := range visibleChildren(child) {
			fmt.Fprintf(&b, "complete -c pkit -n '__fish_seen_subcommand_from %s' -a %q -d %q\n", child.Name, sub.Name, fishEscape(sub.Help))
		}
	}
	return b.String()
}

type ManCmd struct {
	Output string `name:"output" short:"o" type:"path" help:"Write the man page to a file instead of stdout."`
}

func (c *ManCmd) Run(ctx context.Context) error {
	parser, err := kong.New(&CLI{},
		kong.Name("pkit"),
		kong.Description("A complete internal PKI lifecycle management toolkit."),
		kong.ConfigureHelp(kong.HelpOptions{NoExpandSubcommands: true}),
	)
	if err != nil {
		return err
	}
	content := generateManPage(parser.Model.Node)
	if strings.TrimSpace(c.Output) == "" {
		_, err = fmt.Fprint(ui.FromContext(ctx).Writer(), content)
		return err
	}
	if err := os.WriteFile(c.Output, []byte(content), 0o644); err != nil {
		return err
	}
	ui.FromContext(ctx).Success("Man page written to %s", c.Output)
	return nil
}

func roffEscape(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "-", "\\-")
	return s
}

func generateManPage(root *kong.Node) string {
	var b strings.Builder
	b.WriteString(".TH PKIT 1 \"\" \"pkit\" \"User Commands\"\n")
	b.WriteString(".SH NAME\npkit \\- local PKI lifecycle management toolkit\n")
	b.WriteString(".SH SYNOPSIS\n.B pkit\n[\\fIglobal options\\fR] \\fIcommand\\fR [\\fIoptions\\fR]\n")
	b.WriteString(".SH DESCRIPTION\n")
	b.WriteString(roffEscape("pkit manages cryptographic keys, X.509 certificates, CSRs, CRLs, templates, settings, audit events, and keystore backups.\n"))
	b.WriteString(".SH GLOBAL OPTIONS\n")
	for _, flag := range root.Flags {
		if flag.Hidden || flag.Name == "help" {
			continue
		}
		fmt.Fprintf(&b, ".TP\n.B --%s\n%s\n", roffEscape(flag.Name), roffEscape(flag.Help))
	}
	b.WriteString(".SH COMMANDS\n")
	var walk func(node *kong.Node, path []string)
	walk = func(node *kong.Node, path []string) {
		for _, child := range visibleChildren(node) {
			childPath := append(append([]string{}, path...), child.Name)
			b.WriteString(".SS ")
			b.WriteString(roffEscape(strings.Join(childPath, " ")))
			b.WriteString("\n")
			if child.Help != "" {
				b.WriteString(roffEscape(child.Help))
				b.WriteString("\n")
			}
			if flags := flagNames(child); len(flags) > 0 {
				b.WriteString(".RS\n")
				for _, flag := range child.Flags {
					if flag.Hidden || flag.Name == "help" {
						continue
					}
					fmt.Fprintf(&b, ".TP\n.B --%s\n%s\n", roffEscape(flag.Name), roffEscape(flag.Help))
				}
				b.WriteString(".RE\n")
			}
			walk(child, childPath)
		}
	}
	walk(root, nil)
	return b.String()
}
