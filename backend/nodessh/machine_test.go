package nodessh

import (
	"strings"
	"testing"
)

func TestSnippetCommands(t *testing.T) {
	for _, prefix := range []string{"pxc-k8s-", "pxc-balancer-"} {
		testSnippet(t, prefix)
	}
}

func testSnippet(t *testing.T, prefix string) {
	file := prefix + "0123456789abcdef0123456789abcdef.yaml"
	write, remove, err := SnippetCommands("/var/lib/vz/snippets/", file)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{resolveSudo(write, false), resolveSudo(write, true), resolveSudo(remove, false), resolveSudo(remove, true)} {
		if why := judge(OpSnippet, line); why != "" {
			t.Errorf("%s: %s", line, why)
		}
		if judge(OpTest, line) == "" {
			t.Errorf("another operation runs %s", line)
		}
		for _, more := range []string{line + "; id", line + "\nid", "id; " + line, strings.Replace(line, "/vz/", "/v z/", 1), strings.Replace(line, prefix, "", 1), strings.Replace(line, prefix, "pxc-other-", 1)} {
			if judge(OpSnippet, more) == "" {
				t.Errorf("it runs %q", more)
			}
		}
	}
	for folder, file := range map[string]string{"/a b": file, "/a'b": file, "relative": file, "/": file, "/var": "../../etc/passwd", "/srv": "x.yaml", "/mnt": file + "\n"} {
		if _, _, err := SnippetCommands(folder, file); err == nil {
			t.Errorf("%q in %q is taken", file, folder)
		}
	}
}
