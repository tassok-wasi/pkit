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

// Package ui provides consistent, muted terminal output for the pkit CLI.
// Colors use a restrained 256-color palette and are automatically disabled
// for non-terminal writers, when NO_COLOR is set, or when --no-color is used.
package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/term"
)

// Style identifies a semantic text style.
type Style int

const (
	Neutral Style = iota
	Accent
	Header
	Dim
	Success
	Warning
	Error
	Info
)

// muted palette in 256-color ANSI codes, chosen to sit quietly in most
// terminal themes (slate, sage, ochre, brick, teal, gray).
var styleCodes = map[Style]string{
	Accent:  "38;5;67",
	Header:  "1;38;5;67",
	Dim:     "38;5;245",
	Success: "38;5;108",
	Warning: "38;5;179",
	Error:   "38;5;131",
	Info:    "38;5;73",
}

var colorMode atomic.Value // string: auto | always | never

func init() {
	colorMode.Store("auto")
}

// SetColorMode configures color output: auto, always, or never.
func SetColorMode(mode string) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "always", "never", "auto":
		colorMode.Store(strings.ToLower(strings.TrimSpace(mode)))
	default:
		colorMode.Store("auto")
	}
}

// ColorMode returns the active color mode.
func ColorMode() string {
	return colorMode.Load().(string)
}

// Printer writes styled CLI output to a single writer.
type Printer struct {
	out io.Writer
}

// New returns a Printer bound to w.
func New(w io.Writer) *Printer {
	if w == nil {
		w = os.Stdout
	}
	return &Printer{out: w}
}

type printerKey struct{}

// WithPrinter stores p in ctx so commands can write to the caller's writer.
func WithPrinter(ctx context.Context, p *Printer) context.Context {
	return context.WithValue(ctx, printerKey{}, p)
}

// FromContext returns the Printer bound to ctx, falling back to os.Stdout.
func FromContext(ctx context.Context) *Printer {
	if ctx != nil {
		if p, ok := ctx.Value(printerKey{}).(*Printer); ok && p != nil {
			return p
		}
	}
	return New(os.Stdout)
}

// Writer returns the underlying writer.
func (p *Printer) Writer() io.Writer {
	return p.out
}

// Enabled reports whether color output is active for this writer.
func (p *Printer) Enabled() bool {
	switch ColorMode() {
	case "never":
		return false
	case "always":
		return true
	}
	if os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	return IsTerminalWriter(p.out)
}

// IsTerminalWriter reports whether w is a terminal file.
func IsTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

// StyleText renders text with the given style when colors are enabled.
func (p *Printer) StyleText(text string, style Style) string {
	if style == Neutral || !p.Enabled() {
		return text
	}
	code, ok := styleCodes[style]
	if !ok {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

// Printf writes formatted text.
func (p *Printer) Printf(format string, args ...any) {
	fmt.Fprintf(p.out, format, args...)
}

// Println writes a line of text.
func (p *Printer) Println(args ...any) {
	fmt.Fprintln(p.out, args...)
}

// Title prints a prominent title line.
func (p *Printer) Title(format string, args ...any) {
	fmt.Fprintln(p.out, p.StyleText(fmt.Sprintf(format, args...), Header))
}

// Section prints a report section heading.
func (p *Printer) Section(title string) {
	fmt.Fprintln(p.out, p.StyleText("[ "+title+" ]", Header))
}

// Rule prints a muted horizontal rule.
func (p *Printer) Rule() {
	fmt.Fprintln(p.out, p.StyleText(strings.Repeat("─", 60), Dim))
}

// Success prints a muted success line.
func (p *Printer) Success(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintf(p.out, "%s %s\n", p.StyleText("✓", Success), msg)
}

// Warn prints a muted warning line.
func (p *Printer) Warn(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintf(p.out, "%s %s\n", p.StyleText("!", Warning), p.StyleText(msg, Warning))
}

// Error prints a muted error line.
func (p *Printer) Error(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintf(p.out, "%s %s\n", p.StyleText("✗", Error), p.StyleText(msg, Error))
}

// Hint prints a muted informational hint.
func (p *Printer) Hint(format string, args ...any) {
	fmt.Fprintln(p.out, p.StyleText(fmt.Sprintf(format, args...), Dim))
}

// Info prints an informational line.
func (p *Printer) Info(format string, args ...any) {
	fmt.Fprintln(p.out, p.StyleText(fmt.Sprintf(format, args...), Info))
}

// KV is one key/value pair for aligned report blocks.
type KV struct {
	Key        string
	Value      string
	ValueStyle Style
}

// KVBlock prints aligned key/value pairs with a two-space indent.
func (p *Printer) KVBlock(pairs []KV, indent string) {
	width := 0
	for _, pair := range pairs {
		if n := utf8.RuneCountInString(pair.Key); n > width {
			width = n
		}
	}
	for _, pair := range pairs {
		pad := width - utf8.RuneCountInString(pair.Key)
		label := p.StyleText(pair.Key+strings.Repeat(" ", pad), Dim)
		value := p.StyleText(pair.Value, pair.ValueStyle)
		fmt.Fprintf(p.out, "%s%s  %s\n", indent, label, value)
	}
}

// Align controls column alignment.
type Align int

const (
	AlignLeft Align = iota
	AlignRight
)

// Cell is a table cell with optional styling.
type Cell struct {
	Text  string
	Style Style
}

// Plain returns an unstyled cell.
func Plain(text string) Cell { return Cell{Text: text} }

// Styled returns a styled cell.
func Styled(text string, style Style) Cell { return Cell{Text: text, Style: style} }

// Column describes a table column.
type Column struct {
	Header   string
	Align    Align
	MaxWidth int
}

// Table is a borderless, aligned table.
type Table struct {
	Columns []Column
	Rows    [][]Cell
}

func displayWidth(s string) int {
	return utf8.RuneCountInString(s)
}

func truncate(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 3 {
		return string(runes[:max])
	}
	return string(runes[:max-3]) + "..."
}

// Table renders t with a styled header, muted underline, and aligned cells.
// Long cells are truncated according to Column.MaxWidth.
func (p *Printer) Table(t Table) {
	if len(t.Columns) == 0 {
		return
	}
	cols := len(t.Columns)
	widths := make([]int, cols)
	for i, col := range t.Columns {
		w := displayWidth(col.Header)
		if col.MaxWidth > 0 && w > col.MaxWidth {
			w = col.MaxWidth
		}
		widths[i] = w
	}

	rows := make([][]Cell, len(t.Rows))
	for r, row := range t.Rows {
		cells := make([]Cell, cols)
		for i := 0; i < cols; i++ {
			cell := Cell{}
			if i < len(row) {
				cell = row[i]
			}
			cell.Text = strings.ReplaceAll(cell.Text, "\n", " ")
			cell.Text = strings.ReplaceAll(cell.Text, "\t", " ")
			cell.Text = truncate(cell.Text, t.Columns[i].MaxWidth)
			cells[i] = cell
			if n := displayWidth(cell.Text); n > widths[i] {
				widths[i] = n
			}
		}
		rows[r] = cells
	}

	// If the table is wider than the terminal, shrink the widest columns
	// that do not have an explicit cap.
	if termWidth := p.terminalWidth(); termWidth > 0 {
		const gap = 2
		total := gap * (cols - 1)
		for _, w := range widths {
			total += w
		}
		for total > termWidth-1 {
			widest := -1
			for i := range widths {
				if t.Columns[i].MaxWidth > 0 {
					continue
				}
				if widths[i] > 6 && (widest == -1 || widths[i] > widths[widest]) {
					widest = i
				}
			}
			if widest == -1 {
				break
			}
			widths[widest]--
			total--
		}
		// Re-truncate rows to final widths.
		for r := range rows {
			for i := range rows[r] {
				rows[r][i].Text = truncate(rows[r][i].Text, widths[i])
			}
		}
	}

	writeRow := func(cells []string, styles []Style) {
		for i := 0; i < cols; i++ {
			if i > 0 {
				fmt.Fprint(p.out, "  ")
			}
			text := cells[i]
			pad := widths[i] - displayWidth(text)
			if pad < 0 {
				pad = 0
			}
			style := styles[i]
			switch t.Columns[i].Align {
			case AlignRight:
				fmt.Fprint(p.out, strings.Repeat(" ", pad), p.StyleText(text, style))
			default:
				fmt.Fprint(p.out, p.StyleText(text, style), strings.Repeat(" ", pad))
			}
		}
		fmt.Fprintln(p.out)
	}

	headers := make([]string, cols)
	headerStyles := make([]Style, cols)
	underlines := make([]string, cols)
	underlineStyles := make([]Style, cols)
	for i, col := range t.Columns {
		headers[i] = truncate(strings.ToUpper(col.Header), widths[i])
		headerStyles[i] = Header
		w := widths[i]
		if w < 1 {
			w = 1
		}
		underlines[i] = strings.Repeat("─", w)
		underlineStyles[i] = Dim
	}
	writeRow(headers, headerStyles)
	writeRow(underlines, underlineStyles)

	for _, row := range rows {
		texts := make([]string, cols)
		styles := make([]Style, cols)
		for i := 0; i < cols; i++ {
			texts[i] = row[i].Text
			styles[i] = row[i].Style
		}
		writeRow(texts, styles)
	}
}

func (p *Printer) terminalWidth() int {
	f, ok := p.out.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return 0
	}
	w, _, err := term.GetSize(int(f.Fd()))
	if err != nil || w <= 0 {
		return 0
	}
	return w
}

// Pagination prints a consistent footer with an optional next-page hint.
func (p *Printer) Pagination(shown int, total int64, offset int, noun string) {
	p.Printf("\nShowing %d of %d %s(s).\n", shown, total, noun)
	if next := offset + shown; int64(next) < total {
		p.Hint("Next page: --offset %d", next)
	}
}

// JSON writes v as indented JSON followed by a newline.
func (p *Printer) JSON(v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal JSON: %w", err)
	}
	fmt.Fprintln(p.out, string(data))
	return nil
}

// Confirm asks for confirmation on interactive terminals. Non-interactive
// invocations must pass --yes; otherwise an error is returned so destructive
// commands fail closed.
func Confirm(ctx context.Context, prompt string, yes bool) (bool, error) {
	if yes {
		return true, nil
	}
	if !stdinIsTerminal() {
		return false, fmt.Errorf("confirmation required: stdin is not a terminal; re-run with --yes to proceed")
	}
	p := FromContext(ctx)
	p.Printf("%s [y/N]: ", p.StyleText(prompt, Warning))
	line := readLineUnbuffered(os.Stdin)
	answer := strings.ToLower(strings.TrimSpace(line))
	if answer == "y" || answer == "yes" {
		return true, nil
	}
	p.Hint("Aborted.")
	return false, nil
}

func stdinIsTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

func readLineUnbuffered(r *os.File) string {
	var line []byte
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n > 0 {
			if b[0] == '\n' {
				break
			}
			line = append(line, b[0])
		}
		if err != nil {
			break
		}
	}
	return strings.TrimRight(string(line), "\r")
}

// StatusStyle maps entity lifecycle statuses to muted colors.
func StatusStyle(status string) Style {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "ACTIVE", "SIGNED", "VALID", "ISSUED":
		return Success
	case "PENDING":
		return Warning
	case "EXPIRED", "REVOKED", "REJECTED", "COMPROMISED", "DESTROYED":
		return Error
	case "ARCHIVED":
		return Dim
	default:
		return Neutral
	}
}

// CertTypeStyle maps certificate types to muted colors.
func CertTypeStyle(certType string) Style {
	switch strings.ToUpper(strings.TrimSpace(certType)) {
	case "CA":
		return Info
	case "INTERMEDIATE":
		return Accent
	default:
		return Neutral
	}
}

// FormatTime formats a timestamp consistently in UTC.
func FormatTime(t time.Time) string {
	if t.IsZero() {
		return "N/A"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

// FormatDate formats a date consistently in UTC.
func FormatDate(t time.Time) string {
	if t.IsZero() {
		return "N/A"
	}
	return t.UTC().Format("2006-01-02")
}

// RelativeExpiry returns a compact human description of time remaining.
func RelativeExpiry(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	now := time.Now()
	if !t.After(now) {
		return "expired " + compactDuration(now.Sub(t)) + " ago"
	}
	return "in " + compactDuration(t.Sub(now))
}

func compactDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	if d < time.Hour {
		m := int(d.Minutes())
		if m < 1 {
			m = 1
		}
		return fmt.Sprintf("%dm", m)
	}
	if d < 48*time.Hour {
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

// FormatExpiry formats an expiry date with a relative suffix.
func FormatExpiry(t time.Time) string {
	if t.IsZero() {
		return "N/A"
	}
	return FormatDate(t) + " (" + RelativeExpiry(t) + ")"
}

// ExpiryStyle colors expired and soon-expiring timestamps.
func ExpiryStyle(t time.Time) Style {
	if t.IsZero() {
		return Neutral
	}
	now := time.Now()
	if !t.After(now) {
		return Error
	}
	if t.Sub(now) < 30*24*time.Hour {
		return Warning
	}
	return Neutral
}
