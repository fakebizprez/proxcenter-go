package harness

import "testing"

func TestDecoded(t *testing.T) {
	for command, want := range map[string]string{
		`echo 'aGVsbG8gd29ybGQgaGVsbG8=' | base64 -d > x`:             `echo 'hello world hello' | base64 -d > x`,
		`bash -c 'echo '\''aGVsbG8gd29ybGQgaGVsbG8='\'' | base64 -d'`: `bash -c 'echo '\''hello world hello'\'' | base64 -d'`,
		`echo 'aGVsbG8gd29ybGQgaGVsbG8='`:                             `echo 'aGVsbG8gd29ybGQgaGVsbG8='`,
	} {
		if got := decoded(command); got != want {
			t.Errorf("%s: %s", command, got)
		}
	}
}
