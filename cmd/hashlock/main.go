package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/atlas7649/hashlock"
)

type boolFlag interface {
	IsBoolFlag() bool
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}

	switch args[0] {
	case "-h", "-help", "--help", "help":
		usage()
		return 0
	case "generate":
		return runGenerate(args[1:])
	case "verify":
		return runVerify(args[1:])
	case "audit":
		return runAudit(args[1:])
	case "diff":
		return runDiff(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "hashlock: unknown command %q\n", args[0])
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprintln(os.Stdout, `Usage: hashlock <command> [options]

Commands:
  generate <dir> [-o output] [--exclude patterns]
  verify [--json] [--exclude patterns] <dir> <manifest>
  audit <manifest>
  diff [--json] <old-manifest> <new-manifest>`)
}

func runGenerate(args []string) int {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	output := fs.String("o", "-", "output manifest path")
	exclude := fs.String("exclude", "", "comma-separated glob exclusion patterns")

	args = reorderArgs(fs, args)
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: hashlock generate <dir> [-o output] [--exclude patterns]")
		return 2
	}

	manifest, err := hashlock.Generate(fs.Arg(0), hashlock.GenerateOptions{
		Excludes: splitExcludes(*exclude),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashlock: %v\n", err)
		return 2
	}
	if err := writeManifest(*output, manifest); err != nil {
		fmt.Fprintf(os.Stderr, "hashlock: %v\n", err)
		return 2
	}
	return 0
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOutput := fs.Bool("json", false, "print machine-readable JSON report")
	exclude := fs.String("exclude", "", "comma-separated glob exclusion patterns")

	args = reorderArgs(fs, args)
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "usage: hashlock verify [--json] [--exclude patterns] <dir> <manifest>")
		return 2
	}

	excludeProvided := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "exclude" {
			excludeProvided = true
		}
	})

	var excludes []string
	if excludeProvided {
		if strings.TrimSpace(*exclude) == "" {
			excludes = []string{}
		} else {
			excludes = splitExcludes(*exclude)
		}
	}

	manifest, err := readManifest(fs.Arg(1))
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashlock: %v\n", err)
		return 2
	}

	report, err := hashlock.Verify(fs.Arg(0), manifest, hashlock.VerifyOptions{
		Excludes: excludes,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashlock: %v\n", err)
		return 2
	}

	if *jsonOutput {
		if err := writeJSON(os.Stdout, report); err != nil {
			fmt.Fprintf(os.Stderr, "hashlock: %v\n", err)
			return 2
		}
	} else if report.HasProblems() {
		fmt.Printf("missing=%d modified=%d extra=%d\n", len(report.Missing), len(report.Modified), len(report.Extra))
	} else {
		fmt.Println("OK")
	}

	if report.HasProblems() {
		return 1
	}
	return 0
}

func runAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	args = reorderArgs(fs, args)
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: hashlock audit <manifest>")
		return 2
	}

	manifest, err := readManifest(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashlock: %v\n", err)
		return 2
	}
	if err := manifest.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "hashlock: %v\n", err)
		return 1
	}
	fmt.Println("manifest OK")
	return 0
}

func runDiff(args []string) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOutput := fs.Bool("json", false, "print machine-readable JSON diff")

	args = reorderArgs(fs, args)
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "usage: hashlock diff [--json] <old-manifest> <new-manifest>")
		return 2
	}

	oldManifest, err := readManifest(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashlock: %v\n", err)
		return 2
	}
	newManifest, err := readManifest(fs.Arg(1))
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashlock: %v\n", err)
		return 2
	}

	diff, err := hashlock.Diff(oldManifest, newManifest)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashlock: %v\n", err)
		return 2
	}

	if *jsonOutput {
		if err := writeJSON(os.Stdout, diff); err != nil {
			fmt.Fprintf(os.Stderr, "hashlock: %v\n", err)
			return 2
		}
	} else {
		fmt.Printf("added=%d removed=%d changed=%d\n", len(diff.Added), len(diff.Removed), len(diff.Changed))
	}

	if diff.HasChanges() {
		return 1
	}
	return 0
}

func readManifest(path string) (hashlock.Manifest, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return hashlock.Manifest{}, fmt.Errorf("%s: %w", path, err)
	}

	var manifest hashlock.Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return hashlock.Manifest{}, fmt.Errorf("%s: %w", path, err)
	}
	return manifest, nil
}

func splitExcludes(value string) []string {
	result := []string{}
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			result = append(result, part)
		}
	}
	return result
}

func writeManifest(path string, manifest hashlock.Manifest) error {
	if path == "-" {
		return writeJSON(os.Stdout, manifest)
	}

	info, err := os.Stat(path)
	if err == nil {
		if info.IsDir() {
			return fmt.Errorf("%s is a directory", path)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("%s: %w", path, err)
	}

	mode := os.FileMode(0o644)
	if err == nil {
		mode = info.Mode().Perm()
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".hashlock-*")
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	tmpName := tmp.Name()

	cleanup := func() {
		tmp.Close()
		os.Remove(tmpName)
	}
	if err := writeJSON(tmp, manifest); err != nil {
		cleanup()
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("%s: %w", path, err)
	}

	if parent, err := os.Open(dir); err == nil {
		_ = parent.Sync()
		_ = parent.Close()
	}
	return nil
}

func writeJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func reorderArgs(fs *flag.FlagSet, args []string) []string {
	var flags []string
	var positionals []string

	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			positionals = append(positionals, arg)
			i++
			continue
		}

		name := arg
		inline := false
		if strings.HasPrefix(arg, "--") {
			name = arg[2:]
		} else {
			name = arg[1:]
		}
		if idx := strings.IndexByte(name, '='); idx >= 0 {
			name = name[:idx]
			inline = true
		}

		isBool := name == "h" || name == "help"
		if !isBool {
			f := fs.Lookup(name)
			if f == nil {
				positionals = append(positionals, arg)
				i++
				continue
			}
			if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
				isBool = true
			}
		}

		flags = append(flags, arg)
		if !isBool && !inline && i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
		i++
	}

	result := append([]string{}, flags...)
	result = append(result, positionals...)
	return result
}
