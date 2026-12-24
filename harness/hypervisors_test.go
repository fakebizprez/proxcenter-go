package harness

import (
	"testing"
)

func init() {
	scenarios["hypervisors-vmware"] = hyVMwareSteps()
	scenarios["hypervisors-nutanix"] = hyNutanixSteps()
	scenarios["hypervisors-xen"] = hyXenSteps()
	scenarios["hypervisors-hyperv"] = hyWindowsSteps()
}

const (
	hyScoped = `UPDATE rbac_user_roles SET scope_target = 'esx' WHERE id = 'h2'`
	hyLost   = "Go words a lost connection itself."
)

func hyStage(more ...func(testing.TB, *Side)) []Step {
	steps := cnStage("nobody", "elsewhere", "scoped", "mia", "acme")
	last := &steps[len(steps)-1]
	last.Before = cnAll(append(more, tnSQL(hyScoped))...)
	return steps
}

// hyRights are the callers a route that reads the connection id must refuse,
// and in the end someone who has rights on it alone.
func hyRights(what, method, path, id string, body any) []Step {
	missing := tnSend(what+" of another tenant", "mia", method, path, body, 404)
	return []Step{
		tnSend(what+" as a visitor", "", method, path, body, 401),
		tnSend(what+" without the permission", "nobody", method, path, body, 403),
		tnSend(what+" with a grant on another connection", "elsewhere", method, path, body, 200).tnBut("status", tnRule1, "body", tnRule1, id, tnRule1),
		missing,
		tnSend(what+" as a tenant with a virtual datacenter", "acme", method, path, body, 404),
	}
}

func hyVMwareSteps() []Step {
	const at = "/api/v1/vmware/"
	steps := hyStage(hyAddVSphere(newHyVSphere()),
		hySource("esx", "vmware", "", "{{vsphere}}/esxi/", true), hySource("vc", "vmware", "vcenter", "{{vsphere}}/vc", true), hySource("old", "vmware", "vcenter", "{{vsphere}}/old", true),
		hySource("deaf", "vmware", "", "{{vsphere}}/deaf", true), hySource("strict", "vmware", "", "{{vsphere}}/esxi", false), hySource("gone", "vmware", "", "https://127.0.0.1:1", true),
		hySource("hers", "vmware", "", "{{vsphere}}/esxi", true, "tenant", "mia"), hySource("wrong", "vmware", "", "{{vsphere}}/esxi", true, "user", "a<b>&"),
		hySource("nx", "nutanix", "", "https://127.0.0.1:1", true))
	ids := obj{"vmids": list{"vm-1", "vm-2", "vm-1"}}
	return cnJoin(steps,
		hyRights("status", "GET", at+"vc/status", "vsphere", nil),
		tnGet("status of a host", "scoped", at+"esx/status", 200),
		tnGet("status of a vCenter", "admin", at+"vc/status", 200),
		tnGet("status with odd letters in the user", "admin", at+"wrong/status", 200),
		tnGet("status of a host with errors", "admin", at+"deaf/status", 502),
		tnGet("status of a host with a bad certificate", "admin", at+"strict/status", 502).tnBut("body.error", hyLost),
		tnGet("status of a host that is gone", "admin", at+"gone/status", 502).tnBut("body.error", hyLost),
		tnGet("status of nothing", "admin", at+"nope/status", 404),
		tnGet("status of another type", "admin", at+"nx/status", 404),
		tnGet("status with a wrong password", "admin", at+"esx/status", 502).tnBefore(hyBadSecret("esx", "root:nope")),
		tnGet("status with a password alone", "admin", at+"esx/status", 502).tnBefore(hyBadSecret("esx", "alone")),
		tnGet("status of a host that refuses the login politely", "admin", at+"esx/status", 200).tnBefore(hyBadSecret("esx", "polite:nope")),
		tnGet("status with a secret that cannot be read", "admin", at+"esx/status", 502).tnBefore(tnSQL(`UPDATE "Connection" SET "apiTokenEnc" = 'v2:0a1b2c3d:broken' WHERE id = 'esx'`)).tnBut("status", tnHidden, "body", tnHidden),
		tnLost("status without a database", "admin", at+"esx/status").tnBut("status", tnHidden, "body", tnHidden),
		hyRights("list", "GET", at+"vc/vms", "vsphere", nil),
		tnGet("list of a host", "scoped", at+"esx/vms", 200).tnBefore(hyBadSecret("esx", "root:"+hyPassword)),
		tnGet("list of a vCenter", "admin", at+"vc/vms", 200),
		tnGet("list of an old vCenter", "admin", at+"old/vms", 200),
		tnGet("list of a host with errors", "admin", at+"deaf/vms", 500),
		tnGet("list of a host that is gone", "admin", at+"gone/vms", 500).tnBut("body.error", hyLost),
		tnGet("list of the tenant", "mia", at+"hers/vms", 200),
		hyRights("machine", "GET", at+"vc/vms/vm-1", "vsphere", nil),
		tnGet("machine of a host", "scoped", at+"esx/vms/vm-1", 200),
		tnGet("machine of a vCenter", "admin", at+"vc/vms/vm-1", 200),
		tnGet("machine with little to say", "admin", at+"vc/vms/vm-3", 200),
		tnGet("machine that is gone", "admin", at+"vc/vms/vm-gone", 500),
		tnGet("machine that is gone from an odd host", "admin", at+"vc/vms/vm-lost", 404),
		tnGet("machine with markup for an id", "admin", at+"vc/vms/%3C%2Furn:obj%3E", 500).tnBut("status", hyForm, "body", hyForm, "vsphere", hyForm),
		hyRights("networks", "POST", at+"vc/vms/networks", "vsphere", ids),
		tnSend("networks of machines", "scoped", "POST", at+"esx/vms/networks", ids, 200),
		tnSend("networks of a machine that is gone", "admin", "POST", at+"vc/vms/networks", obj{"vmids": list{"vm-gone"}}, 500),
		tnSend("networks of nothing", "admin", "POST", at+"vc/vms/networks", obj{"vmids": list{}}, 400),
		tnSend("networks of odd ids", "admin", "POST", at+"nope/vms/networks", obj{"vmids": list{"a b"}}, 400),
		tnRaw("networks without JSON", "admin", "POST", at+"vc/vms/networks", "{", 400),
		tnSend("networks of a missing host", "admin", "POST", at+"nope/vms/networks", ids, 404),
		tnGet("copy interfaces as a visitor", "", at+"esx/vms/vm-1/copy-interfaces", 401),
		tnGet("copy interfaces without the permission", "nobody", at+"esx/vms/vm-1/copy-interfaces", 403),
		tnGet("copy interfaces with a grant on another connection", "elsewhere", at+"esx/vms/vm-1/copy-interfaces", 403),
		tnGet("copy interfaces of another tenant", "mia", at+"esx/vms/vm-1/copy-interfaces", 404),
		tnGet("copy interfaces as a tenant with a virtual datacenter", "acme", at+"esx/vms/vm-1/copy-interfaces", 404),
		tnGet("copy interfaces", "scoped", at+"esx/vms/vm-1/copy-interfaces", 200),
		tnGet("copy interfaces of a host without any", "admin", at+"vc/vms/vm-2/copy-interfaces", 200),
		tnGet("copy interfaces of a host without a name", "admin", at+"esx/vms/vm-4/copy-interfaces", 200),
		tnGet("copy interfaces of an odd machine", "admin", at+"esx/vms/a.b/copy-interfaces", 400),
		tnGet("copy interfaces of a machine that is gone", "admin", at+"esx/vms/vm-lost/copy-interfaces", 500),
		tnGet("copy interfaces of a missing host", "admin", at+"nope/vms/vm-1/copy-interfaces", 404),
	)
}

// hyBadSecret changes the credentials of a connection.
func hyBadSecret(id, secret string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		keys, err := s.Keyring()
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := keys.Encrypt(secret)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB.Exec(t.Context(), `UPDATE "Connection" SET "apiTokenEnc" = $2 WHERE id = $1`, id, sealed); err != nil {
			t.Error(err)
		}
	}
}

func hyNutanixSteps() []Step {
	const at = "/api/v1/nutanix/"
	steps := hyStage(hyPrism,
		hySource("nx", "nutanix", "", "{{prism}}/", true), hySource("denied", "nutanix", "", "{{prism}}/denied", true), hySource("broken", "nutanix", "", "{{prism}}/broken", true), hySource("empty", "nutanix", "", "{{prism}}/empty", true),
		hySource("gone", "nutanix", "", "https://127.0.0.1:1", true), hySource("strict", "nutanix", "", "{{prism}}", false), hySource("esx", "nutanix", "", "{{prism}}", true), hySource("xo", "xcpng", "", "https://127.0.0.1:1", true))
	return cnJoin(steps,
		hyRights("status", "GET", at+"nx/status", "prism", nil),
		tnGet("status", "scoped", at+"esx/status", 200),
		tnGet("status without the right", "admin", at+"denied/status", 200),
		tnGet("status with an error", "admin", at+"broken/status", 502),
		tnGet("status without clusters", "admin", at+"empty/status", 200),
		tnGet("status of a host that is gone", "admin", at+"gone/status", 502).tnBut("body.error", hyLost),
		tnGet("status with a bad certificate", "admin", at+"strict/status", 502).tnBut("body.error", hyLost),
		tnGet("status of another type", "admin", at+"xo/status", 404),
		tnLost("status without a database", "admin", at+"nx/status").tnBut("status", tnHidden, "body", tnHidden),
		hyRights("list", "GET", at+"nx/vms", "prism", nil),
		tnGet("list", "scoped", at+"esx/vms", 200),
		tnGet("list with an error", "admin", at+"broken/vms", 500),
		tnGet("list without machines", "admin", at+"empty/vms", 200),
		tnGet("list of another type", "admin", at+"xo/vms", 404),
		hyRights("machine", "GET", at+"nx/vms/nx-1", "prism", nil),
		tnGet("machine", "scoped", at+"esx/vms/nx-1", 200),
		tnGet("machine with little to say", "admin", at+"nx/vms/nx-2", 200),
		tnGet("machine that is gone", "admin", at+"nx/vms/nx-9", 500),
		tnGet("machine with a path for an id", "admin", at+"nx/vms/nx-1%2Fx", 500).tnBut("status", hyForm, "body", hyForm, "prism", hyForm),
	)
}

const hyForm = "Node puts the id in its request as it is. Go refuses one that cannot be the id of a machine."

func hyXenSteps() []Step {
	const at = "/api/v1/xcpng/"
	steps := hyStage(hyXen,
		hySource("esx", "xcpng", "xapi", "{{pool}}", true), hySource("member", "xcpng", "xapi", "{{pool}}/member", true), hySource("gateway", "xcpng", "xapi", "{{pool}}/gateway", true), hySource("gone", "xcpng", "xapi", "https://127.0.0.1:1", true),
		hySource("denied", "xcpng", "xapi", "{{pool}}/denied", true), hySource("xo", "xcpng", "", "{{pool}}/", true), hySource("tea", "xcpng", "xo", "{{pool}}/tea", true), hySource("goner", "xcpng", "xo", "https://127.0.0.1:1", true),
		hySource("nx", "nutanix", "", "https://127.0.0.1:1", true))
	const follows = "Node sends the password on to the address the member names. Go does not, because a member could name any."
	wrong := cnAll(hyBadSecret("esx", "root:nope"), hyBadSecret("xo", "root:nope"))
	right := cnAll(hyBadSecret("esx", hyPassword), hyBadSecret("xo", "root:"+hyPassword))
	return cnJoin(steps,
		hyRights("status", "GET", at+"xo/status", "pool", nil),
		tnGet("status of a pool", "scoped", at+"esx/status", 200),
		tnGet("status of a member", "admin", at+"member/status", 200).tnBut("body.data", follows, "pool", follows),
		tnGet("status of a gateway", "admin", at+"gateway/status", 200),
		tnGet("status without the right", "admin", at+"denied/status", 200),
		tnGet("status of a pool that is gone", "admin", at+"gone/status", 502),
		tnGet("status with an odd answer", "admin", at+"tea/status", 200),
		tnGet("status of an Orchestra that is gone", "admin", at+"goner/status", 502),
		tnGet("status of another type", "admin", at+"nx/status", 404),
		tnGet("status of a pool with a wrong password", "admin", at+"esx/status", 200).tnBefore(wrong),
		tnGet("status of an Orchestra with a wrong password", "admin", at+"xo/status", 200),
		tnGet("list of an Orchestra with a wrong password", "admin", at+"xo/vms", 500),
		tnGet("status of a pool with a password alone", "admin", at+"esx/status", 200).tnBefore(right),
		tnGet("status of a pool with a user", "admin", at+"esx/status", 200).tnBefore(hyBadSecret("esx", "root:"+hyPassword)),
		hyRights("list", "GET", at+"xo/vms", "pool", nil),
		tnGet("list of a pool", "scoped", at+"esx/vms", 200),
		tnGet("list of an Orchestra", "admin", at+"xo/vms", 200),
		tnGet("list of a member", "admin", at+"member/vms", 200).tnBut("status", follows, "body", follows, "pool", follows),
		tnGet("list with an error", "admin", at+"tea/vms", 500),
		tnGet("list without the right", "admin", at+"denied/vms", 500).tnBut("pool", "Node asks for the machines and what their guests say at once. Go stops at the first refusal."),
		hyRights("machine", "GET", at+"xo/vms/o-1", "pool", nil),
		tnGet("machine of a pool", "scoped", at+"esx/vms/u-2", 200),
		tnGet("machine of a pool without tools", "admin", at+"esx/vms/u-1", 200),
		tnGet("machine of a pool that is gone", "admin", at+"esx/vms/u-9", 404),
		tnGet("machine without the right", "admin", at+"denied/vms/u-1", 500),
		tnGet("machine of an Orchestra", "admin", at+"xo/vms/o-1", 200),
		tnGet("machine of an Orchestra that is gone", "admin", at+"xo/vms/o-2", 404),
		tnGet("machine of an Orchestra with an error", "admin", at+"xo/vms/o-9", 500),
		tnGet("machine with a path for an id", "admin", at+"xo/vms/o-1%2Fx", 404).tnBut("pool", hyForm),
	)
}

func hyWindowsSteps() []Step {
	const at = "/api/v1/hyperv/"
	const vm = "11111111-2222-3333-4444-555555555555"
	steps := hyStage(hyWindows,
		hySource("hv", "hyperv", "", "http://127.0.0.1:5985/", true, "share", "It's ‘Disks’"), hySource("esx", "hyperv", "", "http://127.0.0.1", false), hySource("tls", "hyperv", "", "https://127.0.0.1", true),
		hySource("strict", "hyperv", "", "https://127.0.0.1", false), hySource("faulty", "hyperv", "", "http://127.0.0.1", true, "user", "faulty"), hySource("broken", "hyperv", "", "http://127.0.0.1", true, "user", "broken"),
		hySource("gone", "hyperv", "", "http://127.255.255.254", true), hySource("nx", "nutanix", "", "https://127.0.0.1:1", true))
	const clear = "Node turns TLS off when the certificate need not be checked. Go keeps it."
	const unchecked = "Node never checks the certificate of a Hyper-V host. Go does, unless the connection says not to."
	return cnJoin(steps,
		hyRights("status", "GET", at+"hv/status", "windows", nil),
		tnGet("status", "scoped", at+"esx/status", 200),
		tnGet("status over TLS", "admin", at+"tls/status", 200).tnBut("windows", clear),
		tnGet("status with a bad certificate", "admin", at+"strict/status", 200).tnBut("status", unchecked, "body", unchecked, "windows", unchecked),
		tnGet("status with a fault", "admin", at+"faulty/status", 502),
		tnGet("status with a script that fails", "admin", at+"broken/status", 502),
		tnGet("status of another type", "admin", at+"nx/status", 404),
		tnGet("status with a wrong password", "admin", at+"esx/status", 200).tnBefore(hyBadSecret("esx", "root:nope")),
		hyRights("list", "GET", at+"hv/vms", "windows", nil),
		tnGet("list with a wrong password", "scoped", at+"esx/vms", 500),
		tnGet("list", "admin", at+"tls/vms", 200).tnBut("windows", clear),
		tnGet("list with a share", "admin", at+"hv/vms", 200),
		tnGet("list with a script that fails", "admin", at+"broken/vms", 500),
		hyRights("machine", "GET", at+"hv/vms/"+vm, "windows", nil),
		tnGet("machine", "admin", at+"hv/vms/"+vm, 200),
		tnGet("machine that prints nothing", "admin", at+"hv/vms/99999999-2222-3333-4444-555555555555", 500),
		tnGet("machine with an odd id", "admin", at+"hv/vms/x'y", 500),
	)
}
