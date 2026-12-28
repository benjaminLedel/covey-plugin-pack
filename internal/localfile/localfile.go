// Package localfile finds the files an action reads or writes in the sandbox.
package localfile

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

// Path resolves a sandbox path against the working directory, without a
// way out through ".." or an absolute path elsewhere.
func Path(ctx context.Context, p string) (string, error) {
	workdir := target.Workdir(ctx)
	if workdir == "" {
		return "", fmt.Errorf("no sandbox working directory")
	}
	p = strings.TrimSpace(p)
	if p == "" {
		return "", fmt.Errorf("local path missing")
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(workdir, p)
	}
	resolved := filepath.Clean(p)
	if resolved != workdir && !strings.HasPrefix(resolved, workdir+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q lies outside the sandbox working directory", p)
	}
	return resolved, nil
}
