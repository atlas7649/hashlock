package hashlock

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
)

func scan(root string, excludes []string) ([]FileEntry, error) {
	cleanRoot := filepath.Clean(root)
	info, err := os.Lstat(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", cleanRoot, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", cleanRoot)
	}

	var entries []FileEntry
	err = filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if path == cleanRoot {
				return fmt.Errorf("%s: %w", cleanRoot, walkErr)
			}
			rel, relErr := filepath.Rel(cleanRoot, path)
			if relErr != nil {
				return fmt.Errorf("%s: %w", path, walkErr)
			}
			return fmt.Errorf("%s: %w", filepath.ToSlash(rel), walkErr)
		}
		if path == cleanRoot {
			return nil
		}

		rel, err := filepath.Rel(cleanRoot, path)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		slashPath := filepath.ToSlash(rel)

		if d.IsDir() {
			if matchAny(excludes, slashPath) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			// Symlinks and special files are intentionally not followed.
			return nil
		}
		if matchFile(excludes, slashPath) {
			return nil
		}

		entry, err := hashFile(path, slashPath)
		if err != nil {
			return err
		}
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})
	if entries == nil {
		entries = []FileEntry{}
	}
	return entries, nil
}

func hashFile(path, relativePath string) (entry FileEntry, err error) {
	file, err := os.Open(path)
	if err != nil {
		return FileEntry{}, fmt.Errorf("open %s: %w", relativePath, err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close %s: %w", relativePath, closeErr)
		}
	}()

	stat, err := file.Stat()
	if err != nil {
		return FileEntry{}, fmt.Errorf("stat %s: %w", relativePath, err)
	}

	hasher := sha256.New()
	size, err := io.Copy(hasher, file)
	if err != nil {
		return FileEntry{}, fmt.Errorf("read %s: %w", relativePath, err)
	}
	if size != stat.Size() {
		return FileEntry{}, fmt.Errorf("file changed while hashing: %s", relativePath)
	}

	return FileEntry{
		Path:   relativePath,
		Size:   size,
		SHA256: hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}

// normalizeExcludePattern trims an exclude pattern and canonicalizes a trailing
// directory marker. Whitespace around or before that marker is removed, and any
// repeated marker slashes collapse to a single slash. Patterns that contain
// only slashes or whitespace normalize to an empty pattern.
func normalizeExcludePattern(pattern string) string {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return ""
	}
	if strings.HasSuffix(pattern, "/") {
		base := pattern
		for {
			next := strings.TrimRight(base, "/")
			next = strings.TrimRightFunc(next, unicode.IsSpace)
			if next == base {
				break
			}
			base = next
		}
		base = strings.TrimSpace(base)
		if base == "" {
			return ""
		}
		pattern = base + "/"
	}
	return pattern
}

func matchAny(patterns []string, candidate string) bool {
	for _, rawPattern := range patterns {
		pattern := normalizeExcludePattern(rawPattern)
		if pattern == "" {
			continue
		}
		// Relative manifest paths never end in a slash, so a trailing slash in
		// an exclusion pattern is only a user-friendly way to denote a directory.
		pattern = strings.TrimRight(pattern, "/")
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		if ok, err := path.Match(pattern, candidate); err == nil && ok {
			return true
		}
		if !strings.Contains(pattern, "/") {
			if ok, err := path.Match(pattern, path.Base(candidate)); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// matchFile applies exclusion patterns to regular files. A trailing slash
// marks a directory-only pattern, so such patterns never exclude files.
func matchFile(patterns []string, candidate string) bool {
	for _, rawPattern := range patterns {
		pattern := normalizeExcludePattern(rawPattern)
		if pattern == "" || strings.HasSuffix(pattern, "/") {
			continue
		}
		if ok, err := path.Match(pattern, candidate); err == nil && ok {
			return true
		}
		if !strings.Contains(pattern, "/") {
			if ok, err := path.Match(pattern, path.Base(candidate)); err == nil && ok {
				return true
			}
		}
	}
	return false
}
