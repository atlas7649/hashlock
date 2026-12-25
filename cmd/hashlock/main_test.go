package main

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/atlas7649/hashlock"
)

func TestReorderArgs(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "flags after positional arguments",
			args: []string{"./site", "-o", "out.json"},
			want: []string{"-o", "out.json", "./site"},
		},
		{
			name: "flags before positional arguments",
			args: []string{"-o", "out.json", "./site"},
			want: []string{"-o", "out.json", "./site"},
		},
		{
			name: "inline flag value",
			args: []string{"./site", "-o=out.json"},
			want: []string{"-o=out.json", "./site"},
		},
		{
			name: "boolean flag after positionals",
			args: []string{"./site", "manifest.json", "--json"},
			want: []string{"--json", "./site", "manifest.json"},
		},
		{
			name: "help flag after positional arguments",
			args: []string{"./site", "-h"},
			want: []string{"-h", "./site"},
		},
		{
			name: "help flag between positional arguments",
			args: []string{"./site", "-h", "manifest.json"},
			want: []string{"-h", "./site", "manifest.json"},
		},
		{
			name: "flag terminator before flags",
			args: []string{"--", "./site", "-o", "out.json"},
			want: []string{"./site", "-o", "out.json"},
		},
		{
			name: "flag terminator after positionals",
			args: []string{"./site", "--", "-o", "out.json"},
			want: []string{"./site", "-o", "out.json"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			fs.String("o", "-", "output")
			fs.Bool("json", false, "json")
			got := reorderArgs(fs, tc.args)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("reorderArgs(%v) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}

func TestSplitExcludes(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  []string
	}{
		{name: "empty", value: "", want: []string{}},
		{name: "whitespace", value: "   ", want: []string{}},
		{name: "spaces around patterns", value: " *.tmp , *.log ", want: []string{"*.tmp", "*.log"}},
		{name: "empty segments", value: "a,,b", want: []string{"a", "b"}},
		{name: "only empty segments", value: " , , ", want: []string{}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := splitExcludes(tc.value)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("splitExcludes(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

func TestRunTopLevelHelp(t *testing.T) {
	for _, arg := range []string{"-h", "-help", "--help", "help"} {
		if got := run([]string{arg}); got != 0 {
			t.Fatalf("run(%q) = %d, want 0", arg, got)
		}
	}
}

func TestWriteManifestPreservesExistingMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest := hashlock.Manifest{
		Version:   hashlock.Version,
		Algorithm: "sha256",
		CreatedAt: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		Files:     []hashlock.FileEntry{},
	}
	if err := writeManifest(path, manifest); err != nil {
		t.Fatalf("writeManifest: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want %v", info.Mode().Perm(), 0o600)
	}
}

func TestWriteManifestRejectsDirectoryOutput(t *testing.T) {
	dir := t.TempDir()
	manifest := hashlock.Manifest{
		Version:   hashlock.Version,
		Algorithm: "sha256",
		CreatedAt: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		Files:     []hashlock.FileEntry{},
	}
	if err := writeManifest(dir, manifest); err == nil {
		t.Fatal("expected an error when the output path is a directory")
	}
}
