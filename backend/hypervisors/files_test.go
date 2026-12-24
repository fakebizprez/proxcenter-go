package hypervisors

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMACOf(t *testing.T) {
	for in, want := range map[string]string{
		"00155d010203": "00:15:5D:01:02:03", "00-15-5d-01-02-03": "00:15:5D:01:02:03", "000000000000": "", "01155d010203": "", "00155d01020": "", "00155d01020g": "", "": "",
	} {
		if got := macOf(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// A disk that cannot be read must stop a migration: without it the copy would
// miss a part of the machine.
func TestPrismDisksLeavesNoneOut(t *testing.T) {
	groups := `{"entities":[{"metadata":{"uuid":"g1"},"status":{"resources":{"disk_list":[{"uuid":"in-group","disk_size_mib":2}]}}}]}`
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/volume_groups/list") {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, groups)
			return
		}
		_, _ = io.WriteString(w, `{"status":{"resources":{"disk_list":[{"device_properties":{"device_type":"CDROM"}},{"uuid":"d1","disk_size_mib":1},{"device_properties":{"device_type":"VOLUME_GROUP"},"volume_group_reference":{"uuid":"g1"}}]}}}`)
	}))
	defer server.Close()
	n := DialPrism(Source{BaseURL: server.URL, User: "u", Password: "p"})
	defer n.Close()
	disks, err := n.Disks(t.Context(), "vm-1")
	if got := fmt.Sprint(disks, err); got != "[{d1 false 1048576} {in-group true 2097152}] <nil>" {
		t.Error(got)
	}
	groups = `{"entities":[]}`
	if disks, err := n.Disks(t.Context(), "vm-1"); err == nil {
		t.Error("a volume group that is not listed is left out:", disks)
	}
	status = http.StatusForbidden
	if disks, err := n.Disks(t.Context(), "vm-1"); err == nil {
		t.Error("volume groups that may not be read are left out:", disks)
	}
}

func TestExportFiles(t *testing.T) {
	leaseWait = time.Millisecond
	defer func() { leaseWait = 2 * time.Second }()
	state, asked := "initializing", 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		if asked == 3 {
			state = "ready"
		}
		_, _ = fmt.Fprintf(w, `<name>state</name><val xsi:type="HttpNfcLeaseState">%s</val><deviceUrl><key>k0</key><url>https://*/nfc/a&amp;b.vmdk</url><disk>true</disk><targetId>disk-0.vmdk</targetId><fileSize>12</fileSize></deviceUrl><deviceUrl><key>k1</key><url>https://x/nvram</url><disk>false</disk></deviceUrl><localizedMessage>The disk is &lt;locked&gt;</localizedMessage>`, state)
	}))
	defer server.Close()
	v := &VSphere{URL: server.URL + "/sdk", remote: newRemote("ESXi", true)}
	files, err := v.ExportFiles(t.Context(), "lease-1")
	host := strings.TrimPrefix(server.URL, "http://")
	if got, want := fmt.Sprint(files, err), "[{k0 disk-0.vmdk https://"+host+"/nfc/a&b.vmdk 12 true} {k1  https://x/nvram 0 false}] <nil>"; got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
	state = "error"
	if _, err := v.ExportFiles(t.Context(), "lease-1"); err == nil || err.Error() != "NFC lease error: The disk is <locked>" {
		t.Error(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := v.ExportFiles(ctx, "lease-1"); err == nil {
		t.Error("waits after the end")
	}
}

func TestParseMachine(t *testing.T) {
	p := func(name, value string) string {
		return "<propSet><name>" + name + "</name><val>" + value + "</val></propSet>"
	}
	m := parseMachine(p("name", "a &amp; b") + p("config.guestId", "windows9_64Guest") + p("config.firmware", "efi") + p("config.version", "vmx-19") + p("runtime.powerState", "poweredOn"))
	if m.Name != "a & b" || !m.EFI || !m.Windows() || m.Version != "vmx-19" || m.CPUs != 1 || m.Cores != 1 || m.MemoryMB != 512 || m.Tracking != nil || len(m.Disks) != 0 {
		t.Errorf("%+v", m)
	}
}
