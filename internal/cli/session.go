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
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/alecthomas/kong"
	"github.com/tassok-wasi/pkit/internal/cli/auth"
	"github.com/tassok-wasi/pkit/internal/service"
)

type helpExit struct{}

// RunSession runs an interactive command loop against an unlocked service.
// Each line is parsed with the same kong grammar as one-shot commands.
func RunSession(ctx context.Context, svc *service.Service, in io.Reader, out io.Writer) error {
	fmt.Fprintln(out, "pkit session. Type 'help' for commands, 'exit' to quit.")
	fmt.Fprintln(out, "Session commands: help, unlock, lock, exit/quit")

	reader := bufio.NewReader(in)
	restoreReader := auth.UseReader(reader)
	defer restoreReader()

	for {
		fmt.Fprint(out, "pkit> ")
		rawLine, err := reader.ReadString('\n')
		atEOF := errors.Is(err, io.EOF)
		if err != nil && !atEOF {
			return err
		}
		if len(rawLine) == 0 && atEOF {
			fmt.Fprintln(out)
			return nil
		}
		line := strings.TrimSpace(rawLine)
		if line == "" {
			if atEOF {
				fmt.Fprintln(out)
				return nil
			}
			continue
		}
		tokens, parseErr := splitArgs(line)
		if parseErr != nil {
			fmt.Fprintf(out, "error: %v\n", parseErr)
			if atEOF {
				return nil
			}
			continue
		}
		if len(tokens) == 0 {
			if atEOF {
				return nil
			}
			continue
		}

		switch strings.ToLower(tokens[0]) {
		case "exit", "quit":
			return nil
		case "unlock":
			password, err := auth.PromptPassword("Enter keystore password: ")
			if err != nil {
				fmt.Fprintf(out, "error: %v\n", err)
				continue
			}
			if err := svc.UnlockKeystore(ctx, password); err != nil {
				fmt.Fprintf(out, "error: %v\n", err)
				continue
			}
			fmt.Fprintln(out, "Keystore unlocked.")
			continue
		case "lock":
			svc.LockKeystore()
			fmt.Fprintln(out, "Keystore locked. Run 'unlock' before private-key operations.")
			continue
		case "help":
			if len(tokens) == 1 {
				tokens = []string{"--help"}
			} else {
				tokens = append(tokens[1:], "--help")
			}
		}

		app := &CLI{}
		parser, err := kong.New(app,
			kong.Name("pkit"),
			kong.Description("A complete internal PKI lifecycle management toolkit."),
			kong.ConfigureHelp(kong.HelpOptions{NoExpandSubcommands: true}),
			kong.BindTo(ctx, (*context.Context)(nil)),
			kong.Writers(out, out),
			kong.Exit(func(int) { panic(helpExit{}) }),
		)
		if err != nil {
			fmt.Fprintf(out, "error: %v\n", err)
			continue
		}
		kongCtx, helpShown, err := parseSessionLine(parser, tokens)
		if err != nil {
			fmt.Fprintf(out, "error: %v\n", err)
			continue
		}
		if helpShown {
			if atEOF {
				return nil
			}
			continue
		}
		if err := kongCtx.Run(svc); err != nil {
			fmt.Fprintf(out, "error: %v\n", err)
		}
		if atEOF {
			return nil
		}
	}
}

func parseSessionLine(parser *kong.Kong, tokens []string) (ctx *kong.Context, helpShown bool, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			if _, ok := recovered.(helpExit); ok {
				ctx = nil
				helpShown = true
				err = nil
				return
			}
			panic(recovered)
		}
	}()
	ctx, err = parser.Parse(tokens)
	return ctx, false, err
}

// splitArgs splits a session command line into arguments, honoring single and
// double quotes and backslash escapes.
func splitArgs(line string) ([]string, error) {
	var args []string
	var current strings.Builder
	inSingle, inDouble, escaped, hasToken := false, false, false, false
	flush := func() {
		if hasToken {
			args = append(args, current.String())
			current.Reset()
			hasToken = false
		}
	}
	for _, r := range line {
		if escaped {
			current.WriteRune(r)
			escaped = false
			hasToken = true
			continue
		}
		if r == '\\' && !inSingle {
			escaped = true
			hasToken = true
			continue
		}
		if r == '\'' && !inDouble {
			inSingle = !inSingle
			hasToken = true
			continue
		}
		if r == '"' && !inSingle {
			inDouble = !inDouble
			hasToken = true
			continue
		}
		if (r == ' ' || r == '\t' || r == '\r' || r == '\n') && !inSingle && !inDouble {
			flush()
			continue
		}
		current.WriteRune(r)
		hasToken = true
	}
	if escaped {
		return nil, errors.New("trailing escape character")
	}
	if inSingle || inDouble {
		return nil, errors.New("unterminated quote")
	}
	flush()
	return args, nil
}
