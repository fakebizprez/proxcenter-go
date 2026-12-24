package hypervisors

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHypervMount(t *testing.T) {
	for _, c := range [][3]string{
		{`D:\HYPERV\vm\Virtual Hard Disks\vm.vhdx`, `D:\HYPERV`, "/mnt/hyperv/vm/Virtual Hard Disks/vm.vhdx"},
		{`d:/hyperv/vm.vhdx`, `D:\HYPERV\\`, "/mnt/hyperv/vm.vhdx"},
		{`D:\HYPERV2\vm.vhdx`, `D:\HYPERV`, "/mnt/hyperv/vm.vhdx"},
		{`D:\HYPERV\`, `D:\HYPERV`, "/mnt/hyperv/HYPERV"},
		{`D:\a\b.vhdx`, "", "/mnt/hyperv/b.vhdx"},
	} {
		if got := hypervMount(c[0], c[1]); got != c[2] {
			t.Errorf("%s in %s: %s, want %s", c[0], c[1], got, c[2])
		}
	}
}

func TestPSQuote(t *testing.T) {
	if got := psQuote("a'b‘c’d‚e‛"); got != "'a''b''c''d''e'''" {
		t.Error(got)
	}
}

func TestEL10(t *testing.T) {
	for _, c := range []struct {
		guest
		want bool
	}{
		{guest{ID: "rhel10_64Guest"}, true},
		{guest{ID: "rhel9_64Guest", OS: "Red Hat Enterprise Linux 9 (64-bit)"}, false},
		{guest{OS: "Rocky Linux 10.1"}, true},
		{guest{OS: "Rocky Linux 8.10"}, false},
		{guest{OS: "Debian 10"}, false},
		{guest{OS: "AlmaLinux 9", Detailed: "distroName='AlmaLinux' distroVersion='10.1'"}, true},
		{guest{ID: "rhel10_64Guest", Detailed: "distroName='AlmaLinux' distroVersion='9.4'"}, false},
		{guest{ID: "rhel10_64Guest", Detailed: "kernelVersion='6.12.0-1.el10.x86_64_v2' distroName='AlmaLinux' distroVersion='10'"}, false},
		{guest{Detailed: "kernelVersion='6.12.0-1.el10.x86_64'"}, true},
	} {
		if c.el10() != c.want {
			t.Errorf("%+v: %t", c.guest, !c.want)
		}
	}
}

func TestUnescape(t *testing.T) {
	if got := unescape("&lt;a&gt; &amp;amp; &#65;&#x42; &#0; &nope;"); got != "<a> &amp; AB &#0; &nope;" {
		t.Error(got)
	}
}

func TestPowerShellErrors(t *testing.T) {
	if got := powerShellErrors("#< CLIXML\n<Objs><S S=\"Error\">a &lt;b&gt;_x000D__x000A_</S><S S=\"Warning\">w</S><S S=\"Error\"> </S></Objs>"); got != "a <b>" {
		t.Errorf("%q", got)
	}
	if got := powerShellErrors(" plain "); got != "plain" {
		t.Errorf("%q", got)
	}
}

// A redirect would send the password to an address nobody chose.
func TestNoRedirects(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	s := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer s.Close()
	source := Source{Type: "vmware", BaseURL: s.URL, User: "root", Password: "pw"}
	if _, err := DialVSphere(t.Context(), source); err == nil {
		t.Error("a redirect counted as a session")
	}
	if _, err := newPrism(source).call(t.Context(), http.MethodPost, "/vms/list", object{}); err == nil || !strings.Contains(err.Error(), "307") {
		t.Error(err)
	}
	if reached {
		t.Error("the other server got the request")
	}
}

func TestAHypervisorCannotEndTheAnswer(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for range 70 {
			_, _ = w.Write(make([]byte, 1<<20))
		}
	}))
	defer s.Close()
	r := newRemote("host", false)
	if _, _, err := r.send(t.Context(), soapTimeout, "GET", s.URL, nil, ""); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Error(err)
	}
}
