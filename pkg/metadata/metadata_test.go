package metadata

import (
	"bytes"
	"strings"
	"testing"
)

func TestPrintWritesToWriter(t *testing.T) {
	var buf bytes.Buffer
	Print(&buf)
	if buf.Len() == 0 {
		t.Fatal("Print wrote nothing to writer")
	}
}

func TestPrintFullWritesToWriterWithoutDuplicateGitTime(t *testing.T) {
	var buf bytes.Buffer
	PrintFull(&buf)
	out := buf.String()
	if out == "" {
		t.Fatal("PrintFull wrote nothing to writer")
	}
	if !strings.Contains(out, "- Name") {
		t.Fatalf("PrintFull output missing Name line:\n%s", out)
	}
	if n := strings.Count(out, "- Git Time"); n != 1 {
		t.Fatalf("PrintFull printed Git Time %d times, want 1:\n%s", n, out)
	}
}
