package scanner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// knownExtensions are the output extensions stripped from a base name, longest
// first so ".unc.txt" wins over ".txt".
var knownExtensions = []string{".relay.txt", ".unc.txt", ".jsonl", ".json", ".html", ".xml", ".csv", ".txt"}

// OutputPath turns an output base name into a file name with extension ext.
// One known extension is stripped first (case-insensitively), so -o plain.txt
// writes plain.txt and not plain.txt.txt.
func OutputPath(base, ext string) string {
	lower := strings.ToLower(base)
	for _, known := range knownExtensions {
		if strings.HasSuffix(lower, known) {
			base = base[:len(base)-len(known)]
			break
		}
	}
	return base + ext
}

// CreateOutputFile creates filename, and the directories above it, or opens
// it to append to with appendToFile.
func CreateOutputFile(filename string, appendToFile bool) (*os.File, error) {
	if filename == "" {
		return nil, errors.New("empty filename")
	}

	dir := filepath.Dir(filename)

	if dir != "" {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			err := os.MkdirAll(dir, os.ModePerm)
			if err != nil {
				return nil, err
			}
		}
	}

	if appendToFile {
		return os.OpenFile(filename, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	}
	return os.Create(filename)
}

// CheckOverwrite refuses output paths that already exist unless force is set,
// and two outputs that would write the same file.
func CheckOverwrite(paths []string, force bool) error {
	seen := make(map[string]bool, len(paths))
	var existing []string
	for _, p := range paths {
		key := filepath.Clean(p)
		if seen[key] {
			return fmt.Errorf("two outputs would write %s; give them different names", p)
		}
		seen[key] = true
		if _, err := os.Stat(p); err == nil {
			existing = append(existing, p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("output %s: %w", p, err)
		}
	}
	if len(existing) > 0 && !force {
		return fmt.Errorf("output files already exist: %s (use --force to overwrite them)", strings.Join(existing, ", "))
	}
	return nil
}
