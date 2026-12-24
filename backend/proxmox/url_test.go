package proxmox

import "testing"

func TestSplitURL(t *testing.T) {
	for address, want := range map[string]string{
		" HTTPS://Example.Test:443/a/../b c/?q#f ": "https://example.test /b%20c/", "http://h:8080": "http://h:8080 /", "https://[2001:DB8::1]/x": "https://[2001:db8::1] /x",
		"https://a:b@h/": "", "ftp://h/": "", "h": "", "https://": "",
	} {
		origin, path, err := SplitURL(address)
		if got := origin + " " + path; err == nil && got != want || err != nil && want != "" {
			t.Errorf("%q: %q, %v, want %q", address, got, err, want)
		}
	}
}
