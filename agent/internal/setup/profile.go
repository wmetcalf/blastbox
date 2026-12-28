package setup

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/BurntSushi/toml"
	"github.com/wmetcalf/blastbox/agent/internal/config"
	"os"
	"path/filepath"
	"slices"
)

// WorkerProfile is local, trusted software supplied with an engine. The token
// supplies no executable paths, command arguments or sandbox settings.
func WorkerProfile(raw []byte, o InitOptions, grants []string) ([]byte, string, error) {
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	var p struct {
		Engines   []config.Engine `toml:"engine"`
		Jail      *config.Nsjail  `toml:"nsjail"`
		Interface string          `toml:"ingress_interface"`
	}
	md, err := toml.Decode(string(raw), &p)
	if err != nil {
		return nil, "", err
	}
	if len(md.Undecoded()) != 0 || len(p.Engines) == 0 {
		return nil, "", errors.New("use the engine package's worker.toml with [[engine]], optional [nsjail] and ingress_interface only")
	}
	sandbox := "nsjail"
	if o.GOOS == "darwin" {
		sandbox = "seatbelt"
	}
	for _, e := range p.Engines {
		if !slices.Contains(grants, e.Name) {
			return nil, "", fmt.Errorf("invitation does not grant engine %q", e.Name)
		}
		if e.Sandbox != sandbox {
			return nil, "", fmt.Errorf("%s needs %s on %s", e.Name, sandbox, o.GOOS)
		}
		if len(e.Argv) == 0 || !filepath.IsAbs(e.Argv[0]) {
			return nil, "", fmt.Errorf("missing absolute executable for %s", e.Name)
		}
		if fi, err := os.Stat(e.Argv[0]); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0111 == 0 {
			return nil, "", fmt.Errorf("install the %s engine first (%s)", e.Name, e.Argv[0])
		}
	}
	if sandbox == "nsjail" && p.Jail == nil {
		return nil, "", errors.New("install the Linux engine package with its pinned [nsjail] profile")
	}
	files := map[string]any{"ingress": o.Ingress, "claim": true, "state_dir": o.StateDir, "cert_file": filepath.Join(o.Dir, "node.crt"), "key_file": filepath.Join(o.Dir, "node.key"), "ca_file": filepath.Join(o.Dir, "ca.crt")}
	if o.CAFile != "" {
		files["ca_file"] = o.CAFile
		files["node_ca_file"] = filepath.Join(o.Dir, "node-ca.crt")
	}
	cfg := config.Config{Ingress: o.Ingress, StateDir: o.StateDir, Engines: p.Engines, Nsjail: p.Jail, IngressInterface: p.Interface}
	if err := cfg.ValidateProfile(o.GOOS); err != nil {
		return nil, "", err
	}
	for _, check := range sandboxChecks(&cfg, o.GOOS, appArmorAttaches) {
		if check.Status == Fail {
			return nil, "", errors.New(check.Detail)
		}
	}
	var b bytes.Buffer
	if err := toml.NewEncoder(&b).Encode(files); err != nil {
		return nil, "", err
	}
	b.Write(raw)
	var parsed config.Config
	if md, err := toml.Decode(b.String(), &parsed); err != nil || len(md.Undecoded()) != 0 {
		return nil, "", errors.New("invalid combined worker profile")
	}
	return b.Bytes(), p.Interface, nil
}

// PublishProfile validates the exact bytes, including identity files, before
// atomically creating a new config. Never overwrite an operator's config.
func PublishProfile(path string, raw []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".profile-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if _, err := config.Load(f.Name()); err != nil {
		return err
	}
	return os.Link(f.Name(), path)
}
