package harness

import (
	"net/url"
	"testing"
)

// The routes that open a console. What goes through the consoles themselves is
// compared in console_socket_test.go.
func init() {
	scenarios["console-guest"] = consoleGuest()
	scenarios["console-spice"] = consoleSpice()
	scenarios["console-node"] = consoleNode()
}

const (
	coGuests = "/api/v1/connections/{{conn}}/guests"
	coRow    = "database.audit_logs.added.0."
	coEmpty  = "Node says that a console was opened, and then fails on the empty answer. Go says that none was."
	coWords  = "Node shows an error of its own language. Go says what is wrong with the answer."
	coNode   = "/api/v1/connections/{{conn}}/nodes/pve1/terminal"
)

func coTask(kind, id string) string {
	return "UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:" + kind + ":" + id + ":root@pam!harness:"
}

// coAnswer changes what Proxmox answers to one call.
func coAnswer(call string, data any) func(t testing.TB, s *Side) {
	return func(_ testing.TB, s *Side) { s.PVE.Answer(call, data) }
}

func coSpiceConfig(change obj) obj {
	out := obj{"type": "spice", "host": "pvespiceproxy:6BCD1234:100:pve1::c2lnbmF0dXJl", "proxy": "http://pve1.lab.test:3129", "tls-port": 61000,
		"password": "c3BpY2UtcGFzc3dvcmQ", "ca": `-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n`, "host-subject": "OU=PVE Cluster Node,O=Proxmox Virtual Environment,CN=pve1.lab.test",
		"title": "VM 100", "delete-this-file": 1, "secure-attention": "Ctrl+Alt+Ins", "toggle-fullscreen": "Shift+F11", "release-cursor": "Ctrl+Alt+R"}
	for k, v := range change {
		if v == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

func consoleGuest() []Step {
	const web, dns = "/qemu/pve1/100/console", "/lxc/pve2/200/console"
	open := func(name, as, path string, status int) Step {
		return tnSend(name, as, "POST", coGuests+path, nil, status)
	}
	answers := func(_ testing.TB, s *Side) {
		s.PVE.Answer("POST /nodes/pve1/qemu/100/vncproxy", obj{"port": "5900", "ticket": "PVEVNC:6BCD1234::c2VjcmV0+/=", "user": "root@pam!harness", "cert": "-----BEGIN CERTIFICATE-----", "upid": coTask("vncproxy", "100")})
		s.PVE.Answer("POST /nodes/pve2/lxc/200/vncproxy", obj{"port": 5901, "ticket": "PVEVNC:6BCD1235::c2VjcmV0"})
	}
	return append(tnStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		open("machine", "admin", web, 200).tnBefore(answers),
		open("container", "admin", dns, 200),
		tnSend("machine with a body that is not JSON", "admin", "POST", coGuests+web, nil, 200).coRaw(`{`),
		open("visitor", "", web, 401),
		open("without the permission", "nobody", web, 403),
		open("with a grant on another connection", "elsewhere", web, 403),
		open("with a grant on the machine", "elsewhere", web, 200).tnBefore(ndScope("vm", "{{conn}}:pve1:qemu:100")),
		open("with a grant on another machine", "elsewhere", dns, 403),
		open("with an API token", "", web, 401).coHeader("Authorization", "Bearer pxc_nope"),
		open("from another site", "admin", web, 403).coHeader("Origin", "https://evil.example"),
		open("another kind of guest", "admin", "/openvz/pve1/100/console", 400),
		open("a bad node name", "admin", "/qemu/pve_1!/100/console", 400),
		open("a bad number", "admin", "/qemu/pve1/1x0/console", 400),
		open("an unknown connection", "admin", web, 0).coPath("/api/v1/connections/nope/guests"+web).coCrash(),
		open("a virtual datacenter opens its own machine", "acme", web, 200).tnBefore(tnSQL(tnAcmeVDC...)).tnBut("body.data.novncUrl", "Node tells a customer the address of the cluster of the provider. No page uses it."),
		open("a virtual datacenter opens the container of someone else", "acme", dns, 404),
		open("a virtual datacenter opens its machine on another node", "acme", "/qemu/pve2/100/console", 403),
		open("a virtual datacenter opens a machine that does not exist", "acme", "/qemu/pve1/999/console", 404),
		open("a virtual datacenter user without a grant here", "acme-else", web, 403),
		open("a tenant without a virtual datacenter", "other", web, 0).coCrash(),
		open("Proxmox refuses", "admin", web, 500).tnBefore(coAnswer("POST /nodes/pve1/qemu/100/vncproxy", PVERefusal{500, "VM 100 not running"})),
		open("Proxmox answers nothing", "admin", web, 0).tnBefore(coAnswer("POST /nodes/pve1/qemu/100/vncproxy", nil)).coCrash().except(coRow+"status", coEmpty, coRow+"error_message", coEmpty, coRow+"details.upid", coEmpty),
		open("Proxmox is down", "admin", web, 500).tnBefore(breakPVE(Down)),
		open("a virtual datacenter while Proxmox is down", "acme", web, 503),
		open("the database is lost", "admin", web, 0).tnBefore(breakPVE(Healthy)).ndLost().coCrash(),
		tnGet("read", "admin", coGuests+web, 405),
	)
}

func consoleSpice() []Step {
	const web, call = "/qemu/pve1/100/spice", "POST /nodes/pve1/qemu/100/spiceproxy"
	open := func(name, as, path string, status int) Step {
		return tnSend(name, as, "POST", coGuests+path, nil, status)
	}
	with := func(name string, change obj, status int) Step {
		return open(name, "admin", web, status).tnBefore(coAnswer(call, coSpiceConfig(change)))
	}
	return append(tnStage("nobody", "elsewhere", "acme", "other"),
		with("machine", nil, 200),
		with("machine with only a plain port", obj{"tls-port": nil, "port": "61001", "proxy": nil, "password": nil}, 200),
		with("no ticket", obj{"host": nil}, 500),
		with("no port", obj{"tls-port": nil}, 500),
		with("a port that is no number", obj{"tls-port": "x"}, 500),
		with("a container", nil, 0).coPath(coGuests+"/lxc/pve2/200/spice"),
		open("visitor", "", web, 401),
		open("without the permission", "nobody", web, 403),
		open("with a grant on another connection", "elsewhere", web, 403),
		open("with a grant on the machine", "elsewhere", web, 200).tnBefore(ndScope("vm", "{{conn}}:pve1:qemu:100")),
		open("with an API token", "", web, 401).coHeader("Authorization", "Bearer pxc_nope"),
		open("from another site", "admin", web, 403).coHeader("Sec-Fetch-Site", "cross-site"),
		open("a bad node name", "admin", "/qemu/pve_1!/100/spice", 400),
		open("a bad number", "admin", "/qemu/pve1/1x0/spice", 400),
		open("an unknown connection", "admin", web, 0).coPath("/api/v1/connections/nope/guests"+web).coCrash(),
		open("a virtual datacenter opens its own machine", "acme", web, 200).tnBefore(tnSQL(tnAcmeVDC...)),
		open("a virtual datacenter opens a machine that does not exist", "acme", "/qemu/pve1/999/spice", 404),
		open("a tenant without a virtual datacenter", "other", web, 0).coCrash(),
		open("Proxmox refuses", "admin", web, 500).tnBefore(coAnswer(call, PVERefusal{500, "VM 100 not running"})),
		open("Proxmox answers nothing", "admin", web, 0).tnBefore(coAnswer(call, nil)).tnBut("body.error", coWords, coRow+"error_message", coWords),
		open("Proxmox is down", "admin", web, 500).tnBefore(breakPVE(Down)),
		open("the database is lost", "admin", web, 0).tnBefore(breakPVE(Healthy)).ndLost().coCrash(),
	)
}

func consoleNode() []Step {
	const call = "POST /nodes/pve1/termproxy"
	answer := obj{"port": 5900, "ticket": "PVEVNC:6BCD1234::c2VjcmV0", "user": "root@pam!harness", "upid": coTask("vncshell", "")}
	open := func(name, as string, status int) Step { return tnSend(name, as, "POST", coNode, nil, status) }
	return append(tnStage("nobody", "elsewhere", "acme", "other"),
		open("shell", "admin", 200).tnBefore(coAnswer(call, answer)),
		open("visitor", "", 401),
		open("without the permission", "nobody", 403),
		open("with a grant on another connection", "elsewhere", 403),
		open("with a grant on the node", "elsewhere", 0).tnBefore(ndScope("node", "{{conn}}:pve1")).tnBut("status", ndChecksNode, "body", ndChecksNode, "proxmox", ndChecksNode, "database.audit_logs", ndChecksNode),
		open("with a grant on another node", "elsewhere", 403).tnBefore(ndScope("node", "{{conn}}:pve2")),
		open("with a grant on the connection", "elsewhere", 200).tnBefore(ndScope("connection", "{{conn}}")),
		open("with an API token", "", 401).coHeader("Authorization", "Bearer pxc_nope"),
		open("from another site", "admin", 403).coHeader("Origin", "https://evil.example"),
		open("a bad node name", "admin", 0).coPath("/api/v1/connections/{{conn}}/nodes/"+url.PathEscape("a b")+"/terminal"),
		open("an unknown connection", "admin", 0).coPath("/api/v1/connections/nope/nodes/pve1/terminal"),
		open("a virtual datacenter", "acme", 404).tnBefore(tnSQL(tnAcmeVDC...)),
		open("a tenant with clusters opens its own", "other", 200).tnBefore(tnSQL(ndMSP...)).coPath("/api/v1/connections/c-msp/nodes/pve1/terminal"),
		open("a tenant with clusters opens the one of the provider", "other", 0),
		open("Proxmox gives no ticket", "admin", 500).tnBefore(coAnswer(call, obj{"port": 5900})),
		open("Proxmox answers nothing", "admin", 500).tnBefore(coAnswer(call, nil)),
		open("Proxmox refuses", "admin", 500).tnBefore(coAnswer(call, PVERefusal{403, "Permission check failed (/nodes/pve1, Sys.Console)"})),
		open("Proxmox is down", "admin", 500).tnBefore(breakPVE(Down)),
		open("the database is lost", "admin", 0).tnBefore(breakPVE(Healthy)).ndLost().tnBut("status", ndNoScope, "body", ndNoScope),
		tnGet("read", "admin", coNode, 405),
	)
}

func (s Step) coHeader(name, value string) Step {
	s.Header = map[string]string{name: value}
	return s
}

func (s Step) coRaw(body string) Step { s.Raw = body; return s }

func (s Step) coPath(path string) Step { s.Path = path; return s }

// coCrash is for a step where Node answers an empty page with a status of 500.
func (s Step) coCrash() Step { return s.except("body", ndCrash, "headers.Content-Type", ndCrash) }
