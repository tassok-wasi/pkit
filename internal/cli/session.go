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
	"os"
	"strings"

	"github.com/alecthomas/kong"
	"github.com/chzyer/readline"
	"github.com/mattn/go-shellwords"
	"github.com/tassok-wasi/pkit/internal/cli/auth"
	"github.com/tassok-wasi/pkit/internal/cli/ui"
	"github.com/tassok-wasi/pkit/internal/service"
	"golang.org/x/term"
)

type helpExit struct{}

type sessionState struct {
	ctx context.Context
	svc *service.Service
	p   *ui.Printer
}

// RunSession runs an interactive command loop against an unlocked service.
// Each line is parsed with the same kong grammar as one-shot commands.
func RunSession(ctx context.Context, svc *service.Service, in io.Reader, out io.Writer) error {
	p := ui.New(out)
	sessionCtx := ui.WithPrinter(ctx, p)

	fmt.Fprintln(out, p.StyleText("pkit session. Type 'help' for commands, 'exit' to quit.", ui.Accent))
	p.Hint("Session commands: help, unlock, lock, exit/quit")

	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		return runSessionReadline(sessionCtx, svc, out, p)
	}
	return runSessionPlain(sessionCtx, svc, in, out, p)
}

func runSessionReadline(ctx context.Context, svc *service.Service, out io.Writer, p *ui.Printer) error {
	cfg := &readline.Config{
		Prompt:                 sessionPrompt(p, svc),
		InterruptPrompt:        "^C",
		EOFPrompt:              "exit",
		HistorySearchFold:      true,
		DisableAutoSaveHistory: true,
	}
	rl, err := readline.NewEx(cfg)
	if err != nil {
		return err
	}
	defer rl.Close()

	state := &sessionState{ctx: ctx, svc: svc, p: p}
	for {
		rl.SetPrompt(sessionPrompt(p, svc))
		line, err := rl.Readline()
		if errors.Is(err, readline.ErrInterrupt) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		tokens, parseErr := splitArgs(line)
		if parseErr != nil {
			p.Error("error: %v", parseErr)
			continue
		}
		if len(tokens) == 0 {
			continue
		}
		if state.handle(tokens) {
			return nil
		}
	}
}

func sessionPrompt(p *ui.Printer, svc *service.Service) string {
	prompt := p.StyleText("pkit", ui.Accent) + "> "
	if !svc.IsKeystoreUnlocked() {
		prompt = p.StyleText("pkit", ui.Accent) + p.StyleText(" [locked]", ui.Warning) + "> "
	}
	return prompt
}

func runSessionPlain(ctx context.Context, svc *service.Service, in io.Reader, out io.Writer, p *ui.Printer) error {
	reader := bufio.NewReader(in)
	restoreReader := auth.UseReader(reader)
	defer restoreReader()

	state := &sessionState{ctx: ctx, svc: svc, p: p}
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
			p.Error("error: %v", parseErr)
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

		exit := state.handle(tokens)
		if atEOF || exit {
			return nil
		}
	}
}

func (s *sessionState) handle(tokens []string) (exit bool) {
	switch strings.ToLower(tokens[0]) {
	case "exit", "quit":
		return true
	case "unlock":
		password, err := auth.PromptPassword("Enter keystore password: ")
		if err != nil {
			s.p.Error("error: %v", err)
			return false
		}
		if err := s.svc.UnlockKeystore(s.ctx, password); err != nil {
			s.p.Error("error: %v", err)
			return false
		}
		s.p.Success("Keystore unlocked.")
		return false
	case "lock":
		s.svc.LockKeystore()
		s.p.Success("Keystore locked. Run 'unlock' before private-key operations.")
		return false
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
		kong.Help(StyledHelp),
		kong.BindTo(s.ctx, (*context.Context)(nil)),
		kong.Writers(s.p.Writer(), s.p.Writer()),
		kong.Exit(func(int) { panic(helpExit{}) }),
	)
	if err != nil {
		s.p.Error("error: %v", err)
		return false
	}
	kongCtx, helpShown, err := parseSessionLine(parser, tokens)
	if err != nil {
		s.p.Error("error: %v", err)
		return false
	}
	if hasColorFlag(tokens) {
		app.ApplyUI()
	}
	if helpShown {
		return false
	}
	if err := kongCtx.Run(s.svc); err != nil {
		s.p.Error("error: %v", err)
	}
	return false
}

func hasColorFlag(tokens []string) bool {
	for _, token := range tokens {
		if token == "--no-color" || token == "--color" || strings.HasPrefix(token, "--color=") {
			return true
		}
	}
	return false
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

// splitArgs splits a session command line into arguments using shell-style
// quoting and escaping.
func splitArgs(line string) ([]string, error) {
	parser := shellwords.NewParser()
	parser.ParseEnv = false
	parser.ParseBacktick = false
	parser.ParseComment = false
	return parser.Parse(line)
}
