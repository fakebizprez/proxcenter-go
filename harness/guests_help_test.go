package harness

import "testing"

// The guest scenarios use the stage of the tenant scenarios. The guest qemu/100
// on pve1 is in the pool of the vDC of acme, and lxc/200 on pve2 is not.
const (
	guConn = "/api/v1/connections/{{conn}}"
	guVM   = guConn + "/guests/qemu/pve1/100"
	guCT   = guConn + "/guests/lxc/pve2/200"
	guKey  = "/api/v1/guests/{{conn}}:qemu:pve1:100"
	guGone = "Configuration file 'nodes/pve1/qemu-server/100.conf' does not exist\n"
	guUPID = "UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:"
)

const (
	guTags     = "Node takes the tags and pool of a guest from its cached inventory, and refuses while that is empty. Go asks the cluster."
	guAsked    = "Go counts a snapshot that was asked for until Proxmox lists it, so requests that arrive together cannot pass the quota. It looks at the task to see whether the snapshot may still come."
	guNeedless = "Node reads the usage of the pool although no snapshot quota is set."
	guTogether = "Node sends the reads of a check at the same time. Go sends them in turn and stops at the first that fails."
	guPicture  = "Go encodes the JPEG picture with its own library, at the same quality."
	guCaught   = "Node answers a failure here with an empty body. Go says what is wrong."
	guOrder    = "Node puts the parts of the guest's name in the wrong order for this check, so a grant on the guest or its node never counts."
	guReal     = "Node believes the node a request names when it checks a right. Go takes the one the cluster reports, so a grant on one node does not open a guest on another."
	guOwn      = "Node shows the backups of a number to anyone with backup.view on any one object. Go needs the right on the guest, or everywhere."
	guReached  = "Without a right everywhere, Go looks only where the cluster of the guest backs up to. Another cluster may have a guest with the same number."
	guFresh    = "Node keeps what a tenant may see for five seconds. Go sees at once that the node has left the vDC."
)

// guStage is tnStage with SSH access to the nodes.
func guStage(users ...string) []Step {
	steps := tnStage(users...)
	for i := range steps {
		if steps[i].Name == "add a connection" {
			steps[i].JSON = obj{"name": "lab", "type": "pve", "baseUrl": "{{pve}}", "insecureTLS": true, "apiToken": PVEToken,
				"sshEnabled": true, "sshUser": "root", "sshAuthMethod": "password", "sshPassword": SSHPassword}
		}
	}
	return steps
}

// guAnswers sets answers of Proxmox, as pairs of a call and its data.
func guAnswers(pairs ...any) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		for i := 0; i < len(pairs); i += 2 {
			s.PVE.Answer(pairs[i].(string), pairs[i+1])
		}
	}
}

func guAll(steps ...func(testing.TB, *Side)) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		for _, f := range steps {
			f(t, s)
		}
	}
}

// guReady gives acme its vDC, lets SSH reach the stand-in and makes tokens.
func guReady(tokens ...string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		tnSQL(tnAcmeVDC...)(t, s)
		sql(`UPDATE "Connection" SET "sshPort" = $1`, s.SSH.Port)(t, s)
		if len(tokens) > 0 {
			tnTokens(tokens...)(t, s)
		}
	}
}

// guGrant narrows the grant of acme-else to one object.
func guGrant(kind, target string) func(testing.TB, *Side) {
	return tnSQL(`UPDATE rbac_user_roles SET scope_type = '` + kind + `', scope_target = '` + target + `' WHERE id = 'g4'`)
}

func guGuest(kind string, vmid int, node, pool, tags string, more ...any) obj {
	o := obj{"id": kind + "/x", "type": kind, "vmid": vmid, "name": "guest", "node": node, "status": "running", "maxcpu": 2, "maxmem": 2147483648, "maxdisk": 10737418240, "cpu": 0.1, "mem": 1073741824, "disk": 0, "uptime": 90000, "template": 0}
	if pool != "" {
		o["pool"] = pool
	}
	if tags != "" {
		o["tags"] = tags
	}
	for i := 0; i < len(more); i += 2 {
		o[more[i].(string)] = more[i+1]
	}
	return o
}

func guPost(name, as, path string, body any, status int) Step {
	return tnSend(name, as, "POST", path, body, status)
}

var guHealthy = breakPVE(Healthy)
