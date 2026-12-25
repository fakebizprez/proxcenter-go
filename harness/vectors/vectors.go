// Package vectors gives a test what the real Node code answers to a list of
// cases, so that Go can be checked against it.
package vectors

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Load reads testdata/vectors.json of the package under test. With
// UPDATE_VECTORS=1, it first makes the file again with testdata/vectors.mts,
// which prints it. That needs Node on the path and the app of
// setup-reference.sh, in .reference or where PROXCENTER_REFERENCE says.
func Load(t *testing.T, into any) {
	t.Helper()
	const file = "testdata/vectors.json"
	if os.Getenv("UPDATE_VECTORS") != "" {
		script, err := filepath.Abs("testdata/vectors.mts")
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "node", "--import", "tsx", script)
		cmd.Dir = os.Getenv("PROXCENTER_REFERENCE")
		if cmd.Dir == "" {
			cmd.Dir = "../../.reference/legacy/frontend"
		}
		cmd.Env = append(os.Environ(), "TSX_TSCONFIG_PATH=tsconfig.json", "NODE_ENV=production", "TZ=UTC", "DATABASE_URL=postgresql://none@127.0.0.1:1/none")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v\n%s", err, stderr.String())
		}
		if err := os.WriteFile(file, out, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(raw, into)
	}
	if err != nil {
		t.Fatal(err)
	}
}
