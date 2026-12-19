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

const usageText = `Usage: hashlock <command> [options] [arguments]

Commands:
  generate [root]          Generate a SHA-256 manifest for a directory tree
  verify [root] [manifest] Verify a directory against a manifest
  audit [manifest]         Validate a manifest's structure and hashes
  diff [old] [new]         Compare two manifests

Use "hashlock <command> -h" for command-specific help.
`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usageText)
		return 2
	}
	if args[0] == "-h" || args[0] == "-help" || args[0] == "--help" || args[0] == "help" {
		fmt.Print(usageText)
		return 0
	}

	switch args[0] {
	case "generate":
		return runGenerate(args[1:])
	case "verify":
		return runVerify(args[1:])
	case "audit":
		return runAudit(args[1:])
	case "diff":
		return runDiff(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "hashlock: unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

func runGenerate(args []string) int {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var output, exclude string
	fs.StringVar(&output, "o", "-", "write the manifest to this file (\"-\" for stdout)")
	fs.StringVar(&output, "output", "-", "write the manifest to this file (\"-\" for stdout)")
	fs.StringVar(&exclude, "exclude", "", "comma-separated glob exclusion patterns")

	reordered := reorderArgs(fs, args)
	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		fmt.Fprintf(os.Stderr, "hashlock generate: %v\n", err)
		return 2
	}

	positional := fs.Args()
	if len(positional) != 1 {
		fmt.Fprintln(os.Stderr, "hashlock generate: expected exactly one directory argument")
		fs.Usage()
		return 2
	}

	manifest, err := hashlock.Generate(positional[0], hashlock.GenerateOptions{
		Excludes: splitExclude(exclude),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashlock generate: %v\n", err)
		return 2
	}

	if err := writeManifest(output, manifest); err != nil {
		fmt.Fprintf(os.Stderr, "hashlock generate: %v\n", err)
		return 2
	}
	return 0
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var jsonOutput bool
	var exclude string
	fs.BoolVar(&jsonOutput, "json", false, "print a machine-readable verification report")
	fs.StringVar(&exclude, "exclude", "", "comma-separated glob exclusion patterns overriding the manifest")

	reordered := reorderArgs(fs, args)
	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		fmt.Fprintf(os.Stderr, "hashlock verify: %v\n", err)
		return 2
	}

	positional := fs.Args()
	if len(positional) != 2 {
		fmt.Fprintln(os.Stderr, "hashlock verify: expected a directory and a manifest")
		fs.Usage()
		return 2
	}

	manifest, err := readManifest(positional[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashlock verify: %v\n", err)
		return 2
	}

	options := hashlock.VerifyOptions{}
	excludeProvided := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "exclude" {
			excludeProvided = true
		}
	})
	if excludeProvided {
		options.Excludes = splitExclude(exclude)
		if options.Excludes == nil {
			options.Excludes = []string{}
		}
	}

	report, err := hashlock.Verify(positional[0], manifest, options)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashlock verify: %v\n", err)
		return 2
	}

	if jsonOutput {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "hashlock verify: %v\n", err)
			return 2
		}
	} else if report.HasProblems() {
		for _, path := range report.Missing {
			fmt.Printf("missing: %s\n", path)
		}
		for _, mismatch := range report.Modified {
			fmt.Printf("modified: %s\n", mismatch.Path)
		}
		for _, path := range report.Extra {
			fmt.Printf("extra: %s\n", path)
		}
	} else {
		fmt.Println("OK: directory matches manifest")
	}

	if report.HasProblems() {
		return 1
	}
	return 0
}

func runAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	reordered := reorderArgs(fs, args)
	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		fmt.Fprintf(os.Stderr, "hashlock audit: %v\n", err)
		return 2
	}

	positional := fs.Args()
	if len(positional) != 1 {
		fmt.Fprintln(os.Stderr, "hashlock audit: expected exactly one manifest argument")
		fs.Usage()
		return 2
	}

	manifest, err := readManifest(positional[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashlock audit: %v\n", err)
		return 2
	}
	if err := manifest.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "hashlock audit: %v\n", err)
		return 1
	}
	return 0
}

func runDiff(args []string) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var jsonOutput bool
	fs.BoolVar(&jsonOutput, "json", false, "print a machine-readable diff")

	reordered := reorderArgs(fs, args)
	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		fmt.Fprintf(os.Stderr, "hashlock diff: %v\n", err)
		return 2
	}

	positional := fs.Args()
	if len(positional) != 2 {
		fmt.Fprintln(os.Stderr, "hashlock diff: expected two manifest arguments")
		fs.Usage()
		return 2
	}

	oldManifest, err := readManifest(positional[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashlock diff: %v\n", err)
		return 2
	}
	newManifest, err := readManifest(positional[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashlock diff: %v\n", err)
		return 2
	}

	diff, err := hashlock.Diff(oldManifest, newManifest)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hashlock diff: %v\n", err)
		return 2
	}

	if jsonOutput {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(diff); err != nil {
			fmt.Fprintf(os.Stderr, "hashlock diff: %v\n", err)
			return 2
		}
	} else if diff.HasChanges() {
		for _, path := range diff.Added {
			fmt.Printf("added: %s\n", path)
		}
		for _, path := range diff.Removed {
			fmt.Printf("removed: %s\n", path)
		}
		for _, change := range diff.Changed {
			fmt.Printf("changed: %s\n", change.Path)
		}
	} else {
		fmt.Println("OK: manifests are identical")
	}

	if diff.HasChanges() {
		return 1
	}
	return 0
}

func readManifest(path string) (hashlock.Manifest, error) {
	if path == "-" {
		decoder := json.NewDecoder(os.Stdin)
		var manifest hashlock.Manifest
		if err := decoder.Decode(&manifest); err != nil {
			return hashlock.Manifest{}, fmt.Errorf("read manifest from stdin: %w", err)
		}
		var trailing interface{}
		if err := decoder.Decode(&trailing); err == nil {
			return hashlock.Manifest{}, fmt.Errorf("read manifest from stdin: unexpected trailing data")
		} else if err != io.EOF {
			return hashlock.Manifest{}, fmt.Errorf("read manifest from stdin: %w", err)
		}
		return manifest, nil
	}

	file, err := os.Open(path)
	if err != nil {
		return hashlock.Manifest{}, err
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	var manifest hashlock.Manifest
	if err := decoder.Decode(&manifest); err != nil {
		return hashlock.Manifest{}, fmt.Errorf("parse manifest %s: %w", path, err)
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); err == nil {
		return hashlock.Manifest{}, fmt.Errorf("parse manifest %s: unexpected trailing data", path)
	} else if err != io.EOF {
		return hashlock.Manifest{}, fmt.Errorf("parse manifest %s: %w", path, err)
	}
	return manifest, nil
}

func writeManifest(path string, manifest hashlock.Manifest) error {
	if path == "-" {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(manifest)
	}

	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}

	file, err := os.CreateTemp(dir, ".hashlock-*")
	if err != nil {
		return err
	}
	tempName := file.Name()
	cleanup := func() {
		_ = os.Remove(tempName)
	}

	mode := os.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
		if mode == 0 {
			mode = 0o644
		}
	}
	if err := file.Chmod(mode); err != nil {
		file.Close()
		cleanup()
		return err
	}

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(manifest); err != nil {
		file.Close()
		cleanup()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		cleanup()
		return err
	}
	if err := file.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tempName, path); err != nil {
		cleanup()
		return err
	}
	if dirFile, err := os.Open(dir); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}

func splitExclude(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			result = append(result, part)
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func reorderArgs(fs *flag.FlagSet, args []string) []string {
	var flags, positionals []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}

		name, inline, _ := splitFlagName(arg)
		f := fs.Lookup(name)
		// The standard flag package only gives -h/-help special meaning when no
		// flag with that name is defined, so a user-defined flag must be reordered
		// like any other flag.
		isHelp := (name == "h" || name == "help") && f == nil
		if f == nil && !isHelp {
			positionals = append(positionals, arg)
			continue
		}

		flags = append(flags, arg)
		if !inline && !isHelp && f != nil && !isBoolFlag(f) && i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}

	return append(flags, positionals...)
}

func splitFlagName(arg string) (string, bool, string) {
	arg = strings.TrimPrefix(arg, "--")
	arg = strings.TrimPrefix(arg, "-")
	if index := strings.IndexByte(arg, '='); index >= 0 {
		return arg[:index], true, arg[index+1:]
	}
	return arg, false, ""
}

func isBoolFlag(f *flag.Flag) bool {
	type boolFlag interface {
		IsBoolFlag() bool
	}
	if bf, ok := f.Value.(boolFlag); ok {
		return bf.IsBoolFlag()
	}
	return false
}
