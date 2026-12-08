// Package setup holds the agent's operator-facing setup commands. Nothing here changes how the
// agent authenticates or confines work: it writes files an operator would otherwise write by hand.
package setup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func absPath(name, p string) error {
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%s must be an absolute path, got %q", name, p)
	}
	return nil
}

func noControl(name, s string) error {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s %q contains a control character", name, s)
		}
	}
	return nil
}

// writeFile writes blob to path through a temp file in the same directory. Without replace an
// existing path (of any kind) is an error; with it the path itself is replaced, so a symlink
// there is never written through.
func writeFile(path string, blob []byte, mode os.FileMode, replace bool) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".blastbox-agent-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(blob); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if replace {
		return os.Rename(tmp, path)
	}
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; pass --force to replace it", path)
		}
		return err
	}
	return nil
}
