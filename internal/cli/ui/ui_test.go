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

package ui

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestTablePlainAlignment(t *testing.T) {
	SetColorMode("never")
	t.Cleanup(func() { SetColorMode("auto") })

	var buf bytes.Buffer
	p := New(&buf)
	p.Table(Table{
		Columns: []Column{
			{Header: "ID"},
			{Header: "Name"},
			{Header: "Count", Align: AlignRight},
		},
		Rows: [][]Cell{
			{Plain("abc"), Styled("Example", Success), Plain("7")},
			{Plain("longer-id"), Plain("Name With Spaces"), Plain("42")},
		},
	})

	got := buf.String()
	want := strings.Join([]string{
		"ID         NAME              COUNT",
		"─────────  ────────────────  ─────",
		"abc        Example               7",
		"longer-id  Name With Spaces     42",
		"",
	}, "\n")
	if got != want {
		t.Fatalf("table mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestTableTruncation(t *testing.T) {
	SetColorMode("never")
	t.Cleanup(func() { SetColorMode("auto") })

	var buf bytes.Buffer
	p := New(&buf)
	p.Table(Table{
		Columns: []Column{
			{Header: "Name", MaxWidth: 8},
		},
		Rows: [][]Cell{{Plain("a-very-long-value")}},
	})
	got := buf.String()
	if !strings.Contains(got, "a-ver...") {
		t.Fatalf("expected truncated value, got:\n%s", got)
	}
	if strings.Contains(got, "a-very-long-value") {
		t.Fatalf("unexpected untruncated value:\n%s", got)
	}
}

func TestTableTruncatesHeaderToColumnWidth(t *testing.T) {
	SetColorMode("never")
	t.Cleanup(func() { SetColorMode("auto") })

	var buf bytes.Buffer
	p := New(&buf)
	p.Table(Table{
		Columns: []Column{{Header: "Long Header", MaxWidth: 6}},
		Rows:    [][]Cell{{Plain("value")}},
	})
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) < 3 {
		t.Fatalf("expected header, underline and row, got:\n%s", buf.String())
	}
	if displayWidth(lines[0]) != displayWidth(lines[1]) {
		t.Fatalf("header and underline widths differ:\n%s", buf.String())
	}
	if !strings.HasPrefix(lines[0], "LON...") {
		t.Fatalf("expected truncated header, got %q", lines[0])
	}
}

func TestStyleTextColorModes(t *testing.T) {
	t.Cleanup(func() { SetColorMode("auto") })

	var buf bytes.Buffer
	p := New(&buf)

	SetColorMode("never")
	if got := p.StyleText("ok", Success); got != "ok" {
		t.Fatalf("never mode styled text = %q", got)
	}

	SetColorMode("always")
	if got := p.StyleText("ok", Success); !strings.Contains(got, "\x1b[") || !strings.Contains(got, "ok") {
		t.Fatalf("always mode expected ANSI styling, got %q", got)
	}

	SetColorMode("auto")
	if p.Enabled() {
		t.Fatal("buffer writer should not enable color in auto mode")
	}
}

func TestKVBlockAlignment(t *testing.T) {
	SetColorMode("never")
	t.Cleanup(func() { SetColorMode("auto") })

	var buf bytes.Buffer
	p := New(&buf)
	p.KVBlock([]KV{
		{Key: "ID", Value: "abc"},
		{Key: "Common Name", Value: "example.test"},
	}, "")
	want := "ID           abc\nCommon Name  example.test\n"
	if buf.String() != want {
		t.Fatalf("KVBlock = %q, want %q", buf.String(), want)
	}
}

func TestPaginationFooter(t *testing.T) {
	SetColorMode("never")
	t.Cleanup(func() { SetColorMode("auto") })

	var buf bytes.Buffer
	p := New(&buf)
	p.Pagination(2, 5, 0, "certificate")
	got := buf.String()
	if !strings.Contains(got, "Showing 2 of 5 certificate(s).") {
		t.Fatalf("missing pagination summary:\n%s", got)
	}
	if !strings.Contains(got, "--offset 2") {
		t.Fatalf("missing next page hint:\n%s", got)
	}
}

func TestExpiryAndStatusStyles(t *testing.T) {
	if ExpiryStyle(time.Now().Add(-time.Hour)) != Error {
		t.Fatal("expired timestamp should use Error style")
	}
	if ExpiryStyle(time.Now().Add(2*24*time.Hour)) != Warning {
		t.Fatal("soon-expiring timestamp should use Warning style")
	}
	if StatusStyle("ACTIVE") != Success {
		t.Fatal("ACTIVE status should use Success style")
	}
	if StatusStyle("REVOKED") != Error {
		t.Fatal("REVOKED status should use Error style")
	}
	if StatusStyle("PENDING") != Warning {
		t.Fatal("PENDING status should use Warning style")
	}
}

func TestConfirmNonInteractive(t *testing.T) {
	if confirmed, err := Confirm(nil, "Delete everything?", false); err == nil || confirmed {
		t.Fatalf("non-interactive confirmation without --yes should fail, got confirmed=%v err=%v", confirmed, err)
	}
	if confirmed, err := Confirm(nil, "Delete everything?", true); err != nil || !confirmed {
		t.Fatalf("--yes confirmation should proceed, got confirmed=%v err=%v", confirmed, err)
	}
}
