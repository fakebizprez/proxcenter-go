package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
)

func TestPlanSlots(t *testing.T) {
	d := func(bus string, controller, unit int) hypervisors.Disk {
		return hypervisors.Disk{Bus: bus, Controller: controller, Unit: unit}
	}
	scsi, sata := d("scsi", 1000, 0), d("sata", 15000, 1)
	for name, c := range map[string]struct {
		disks []hypervisors.Disk
		rules slotRules
		want  string
	}{
		"plain":                       {[]hypervisors.Disk{scsi, scsi}, slotRules{}, "scsi0 scsi1"},
		"boot on SATA":                {[]hypervisors.Disk{scsi, scsi}, slotRules{bootOnSATA: true}, "sata0 scsi1"},
		"all on SATA":                 {[]hypervisors.Disk{scsi, scsi}, slotRules{bootOnSATA: true, dataOnSATA: true}, "sata0 sata1"},
		"a place on IDE is kept":      {[]hypervisors.Disk{d("ide", 201, 1), d("ide", 200, 0)}, slotRules{}, "ide3 ide0"},
		"an odd place on IDE":         {[]hypervisors.Disk{d("ide", 209, 1), d("ide", 200, 0)}, slotRules{}, "ide1 ide0"},
		"a place on SATA is kept":     {[]hypervisors.Disk{sata, d("sata", 15000, 0)}, slotRules{}, "sata1 sata0"},
		"two on one place":            {[]hypervisors.Disk{sata, sata}, slotRules{}, "sata1 sata0"},
		"SATA becomes SCSI":           {[]hypervisors.Disk{sata, sata}, slotRules{sataAsSCSI: true}, "scsi0 scsi1"},
		"chosen":                      {[]hypervisors.Disk{scsi, sata, scsi}, slotRules{buses: []string{"sata", "", "scsi"}}, "sata0 sata1 scsi2"},
		"a full bus goes on as SCSI":  {[]hypervisors.Disk{d("ide", 200, 0), d("ide", 200, 1), d("ide", 201, 0), d("ide", 201, 1), d("ide", 200, 0)}, slotRules{}, "ide0 ide1 ide2 ide3 scsi4"},
		"nothing is claimed for show": {[]hypervisors.Disk{d("ide", 200, 0), scsi}, slotRules{}, "ide0 scsi1"},
	} {
		if got := strings.Join(planSlots(c.disks, c.rules), " "); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestRegions(t *testing.T) {
	usual := checkSettings{true, 8, 4}
	for bytes, want := range map[int64]string{
		0:            "no region (empty disk)",
		1000:         "1 region of 0.0 MiB at offset 0",
		3 * mib:      "1 region of 3 MiB at offset 0",
		8 * mib:      "1 region of 4 MiB at offset 0",
		9 * mib:      "2 regions of 4 MiB: first, last",
		100 * mib:    "10 regions of 4 MiB: first, last and 8 spread (offsets 11 MiB, 22 MiB, 33 MiB, ..., 77 MiB, 88 MiB)",
		64*mib + 512: "10 regions of 4 MiB: first, last and 8 spread (offsets 7 MiB, 14 MiB, 21 MiB, ..., 49 MiB, 56 MiB)",
	} {
		if got := describeRegions(usual.regionsOf(bytes)); got != want {
			t.Errorf("%d: %s, want %s", bytes, got, want)
		}
	}
	for _, s := range []checkSettings{usual, {true, 64, 64}, {true, 64, 1}, {true, 0, 64}} {
		for _, bytes := range []int64{mib, 5 * mib, 77*mib + 5, 129 * mib, 3 * gib, 5000 * gib} {
			end := int64(0)
			for _, r := range s.regionsOf(bytes) {
				if r.offset < end || r.length <= 0 || r.offset+r.length > bytes || r.offset%mib != 0 {
					t.Fatalf("%+v of %d: region %+v after %d", s, bytes, r, end)
				}
				end = r.offset + r.length
			}
		}
	}
}

func TestReadHashes(t *testing.T) {
	sum := strings.Repeat("aB", 32)
	got := fmt.Sprint(readHashes("noise\nR0 "+sum+"\r\nR2 ERR input/output error\nR3 ERR\nR4 short\nR9 "+sum+"\n", 5))
	if want := "[{" + strings.ToLower(sum) + " } { no hash printed} { input/output error} { unknown error} { unexpected output: R4 short}]"; got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
}

func TestPhase(t *testing.T) {
	for line, want := range map[string]string{
		`(50.00/100%)`:                                 copying,
		`  12% [***-------]`:                           copying,
		`[   0.0] virt-v2v: something`:                 " 0",
		`[  12.1] This guest has virtio drivers`:       " 0",
		`[  12.1] A step that nobody knows`:            "A step that nobody knows 0",
		`nothing at all`:                               " 0",
		`{ "message": "Copying disk 1/2", "type": "m"`: "Copying disk 1/2",
	} {
		step, done := phase(line)
		if got := fmt.Sprint(step, " ", done); !strings.HasPrefix(got, want) {
			t.Errorf("%s: %s, want %s", line, got, want)
		}
	}
	_, first := phase("[ 1.0] Copying disk 1/2")
	_, second := phase("[ 1.0] Copying disk 2/2")
	_, half := phase("(50.00/100%)")
	if first >= second || half <= copyFrom || half >= copyUpTo {
		t.Error("the bar goes back:", first, second, half)
	}
}

func TestRoots(t *testing.T) {
	ask := "Enter a number between 1 and 9: "
	for name, c := range map[string]struct{ said, want, pick string }{
		"nobody asked":           {" [1] /dev/sda1 (Debian)\n", "", ""},
		"two systems":            {" [2] /dev/sdb1 (Debian)\r\n [1] /dev/sda1\n [1] /dev/sdc1\n [3] $(reboot)\n" + ask, "", "  [1] /dev/sda1\n  [2] /dev/sdb1 (Debian)"},
		"own snapshots":          {" [1] btrfsvol:/dev/sda2/@ (openSUSE)\n [2] btrfsvol:/dev/sda2/@/.snapshots/1/snapshot (openSUSE)\n" + ask, "btrfsvol:/dev/sda2/@", "  [1] btrfsvol:/dev/sda2/@ (openSUSE)"},
		"snapshots of another":   {" [1] /dev/sda2 (Debian)\n [2] btrfsvol:/dev/sdb2/@/.snapshots/1/snapshot (openSUSE)\n" + ask, "", "  [1] /dev/sda2 (Debian)"},
		"nothing but snapshots":  {" [2] btrfsvol:/dev/sdb2/@/.snapshots/1/snapshot (openSUSE)\n" + ask, "", "  [2] btrfsvol:/dev/sdb2/@/.snapshots/1/snapshot (openSUSE)"},
		"one system, it is that": {" [1] /dev/sda2 (Debian)\n" + ask, "/dev/sda2", "  [1] /dev/sda2 (Debian)"},
	} {
		all := rootsIn(c.said)
		if got := chooseRoot(all); got != c.want {
			t.Errorf("%s: chose %q, want %q", name, got, c.want)
		}
		if got := listRoots(pickable(all)); got != c.pick {
			t.Errorf("%s: offers\n%s\nwant\n%s", name, got, c.pick)
		}
	}
}

func TestDescribeInspection(t *testing.T) {
	windows := "mount /dev/sda2 ok\nroot /dev/sda2 Windows/Users\n"
	paths := func(kinds ...string) string {
		s := ""
		for i, p := range windowsFiles {
			s += "path /dev/sda2 " + p + " " + p + " " + kinds[min(i, len(kinds)-1)] + "\n"
		}
		return s + "end\n"
	}
	for report, want := range map[string]string{
		"":                            "stopped before it could say why",
		"end\n":                       "no NTFS filesystem on the disks",
		"error no appliance\n":        "could not be examined: no appliance",
		"mount /dev/sda1 error bad\n": "/dev/sda1 could not be mounted (bad)",
		"mount /dev/sda1 ok\nroot /dev/sda1 a/b\nend\n": "none of the NTFS filesystems holds a Windows folder: /dev/sda1 (a, b)",
		windows + paths("missing"):                      "none of the NTFS filesystems holds a Windows folder: /dev/sda2 (Windows, Users)",
		windows + paths("dir", "link /other"):           "is a reparse point (/other), not a folder",
		windows + paths("dir", "missing"):               "is missing",
		windows + "dir /dev/sda2 /etc\ndir /dev/sda2 /bin\nfile /dev/sda2 /etc/hosts\n" + paths("dir"): `the file etc\hosts, which libguestfs takes for a Linux system`,
	} {
		if got := describeInspection(report, "It"); !strings.HasPrefix(got, "It found no operating system") || !strings.Contains(got, want) {
			t.Errorf("%q: %s, want %s", report, got, want)
		}
	}
}

func TestXenDrivers(t *testing.T) {
	service := `[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Services\`
	class := `[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\Class\{4d36e96a}]`
	if _, _, _, ok := xenDrivers(service + "XenBus]\nXENPV-EXIT=1\n"); ok {
		t.Error("a scan that failed counts")
	}
	if file, _, _, ok := xenDrivers(service + "xenofobe]\nXENPV-EXIT=0\n"); !ok || file != "" {
		t.Error("another driver is turned off:", file)
	}
	file, services, filters, ok := xenDrivers(strings.Join([]string{service + "XenBus]", class, `"UpperFilters"=` + asMany([]string{"XENFILT"}), class, `"LowerFilters"=` + asMany([]string{"xenfilt", "own"}), class, `"UpperFilters"=` + asMany([]string{"own"}), "XENPV-EXIT=0"}, "\r\n"))
	want := strings.Join([]string{"Windows Registry Editor Version 5.00", "", class, `"UpperFilters"=-`, "", class, `"LowerFilters"=` + asMany([]string{"own"}), "", service + "XenBus]", `"Start"=dword:00000004`, ""}, "\r\n")
	if !ok || file != want || fmt.Sprint(services, filters) != "[XenBus] 2" {
		t.Errorf("%v %v\n%s\nwant\n%s", services, filters, file, want)
	}
	if got := fmt.Sprint(manyTexts(strings.TrimPrefix(asMany([]string{"é", "b"}), "hex(7):"))); got != "[é b]" {
		t.Error(got)
	}
}

func TestReadGuest(t *testing.T) {
	g := readGuest(`<domain><name>web.vmdk</name><memory unit='GiB'>2</memory><vcpu placement='static'>4</vcpu><os firmware='efi'/>
		<libosinfo:os id="http://microsoft.com/win/2k22"/>
		<interface type='network'><mac address='52:54:00:00:00:01'/><source network='a &amp; b'/><model type='e1000'/></interface>
		<interface type='bridge'/></interface>
		<disk type='file' device='disk'><source file='/x'/></disk><disk type='file' device='cdrom'/></disk></domain>`)
	if got, want := fmt.Sprintf("%+v", g), "{name:web memory:2048 cores:4 sockets:1 efi:true tpm:false system:win11 cards:[{model:e1000 mac:52:54:00:00:00:01 network:a & b} {model:virtio mac: network:}] disks:1}"; got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
	if got, want := fmt.Sprintf("%+v", readGuest("")), "{name:vm memory:1024 cores:1 sockets:1 efi:false tpm:false system:l26 cards:[] disks:0}"; got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
	if got := domain(`a<b>&'"`, 1, 0, []string{"/tmp/it's"}); !strings.Contains(got, "<name>a&lt;b&gt;&amp;&apos;&quot;</name>") || !strings.Contains(got, "<source file='/tmp/it&apos;s'/>") || !strings.Contains(got, ">128</memory>") || !strings.Contains(got, "<vcpu>1<") {
		t.Error(got)
	}
}

func TestNextDisk(t *testing.T) {
	v := volumes{{id: "s:vm-7-disk-3"}}
	if got := v.nextDisk(object{"scsi0": "s:vm-7-disk-1,size=1G", "unused0": "s:7/vm-7-disk-5.raw", "cores": 2.0}, 7); got != "vm-7-disk-6" {
		t.Error(got)
	}
	if got := (volumes{}).nextDisk(nil, 7); got != "vm-7-disk-0" {
		t.Error(got)
	}
}
