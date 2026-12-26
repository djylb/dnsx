package dnsx

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Each empty directory atomically records an intent before a multi-step
// operation. Kernel links and unsaved profiles have the lifetime of /run.
type intents string

func (dir intents) begin(tag, id string) error {
	const mode = 0o700
	if err := os.MkdirAll(filepath.Join(string(dir), tag+"."+id), mode); err != nil {
		return fmt.Errorf("record DNS owner: %w", err)
	}
	return nil
}

func (dir intents) done(tag, id string) error {
	err := os.Remove(filepath.Join(string(dir), tag+"."+id))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("forget DNS owner: %w", err)
	}
	return nil
}

func (dir intents) sweep(reap reapFunc, cleanup func(string, string) error) error {
	entries, err := os.ReadDir(string(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list DNS owners: %w", err)
	}
	var failures []error
	for _, entry := range entries {
		tag, id, ok := strings.Cut(entry.Name(), ".")
		if !ok || !entry.IsDir() || !validTag(tag) {
			continue
		}
		err := reap(tag, func() error {
			if err := cleanup(tag, id); err != nil {
				return err
			}
			return dir.done(tag, id)
		})
		if err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
