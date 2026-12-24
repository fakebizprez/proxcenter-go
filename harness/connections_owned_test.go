package harness

func init() { scenarios["connections-owned"], licensed["connections-owned"] = connectionsOwned(), true }

const (
	cnAsk = "Node sends the stored password of a hypervisor to any new address. Go asks for it again, as Node does for a token."
	cnMix = "Node mixes the login of a hypervisor into the token of a cluster, which breaks the token. Go leaves it alone."
)

// connectionsOwned is about the cluster of a tenant in the hands of the provider,
// and about secrets when a connection changes.
func connectionsOwned() []Step {
	const theirs, esxi = cnConns + "/{{theirs}}", cnConns + "/{{esxi}}"
	steps := cnStage("mia")
	see := func(what string) Step { return tnGet(what+" of theirs", "admin", theirs+"/"+what, 0) }
	do := func(what string, body any) Step {
		return tnSend(what+" on theirs", "admin", "POST", theirs+"/"+what, body, 0)
	}
	return cnJoin(steps,
		tnSend("add an ESXi host", "admin", "POST", cnConns, obj{"name": "esxi", "type": "vmware", "baseUrl": "{{pve}}", "insecureTLS": true, "vmwareUser": "root", "vmwarePassword": "se:cret"}, 201).tnSave("esxi", "data.id"),
		tnSend("add a cluster of a tenant", "admin", "POST", cnConns, obj{"name": "theirs", "baseUrl": "{{pve}}", "insecureTLS": true, "apiToken": PVEToken, "ownerTenantId": "mia"}, 201).tnSave("theirs", "data.id"),
		do("check", nil), do("test-ssh", obj{"sshEnabled": true, "sshAuthMethod": "password", "sshPassword": "x"}), do("detect-ceph", nil),
		see("version"), see("fingerprint").cnPort(), see("diagnostics").tnBefore(cnMeasured("durationMs")), see("networks"), see("network-choices?node=pve1"), see("pools"), see("resources"), see("rrd?path=/nodes/pve1"), see("snapshots"), see("storage"), see("tag-access"), see("replication-storages"), see("firewall/options"),
		do("storage", obj{"type": "dir", "storage": "x1", "fields": obj{"path": "/srv"}, "content": list{"iso"}, "enabled": false}), do("pools", obj{"poolid": "new"}),
		tnSend("detect Ceph as its tenant", "mia", "POST", theirs+"/detect-ceph", nil, 200),

		tnSend("send the login of a hypervisor to a cluster", "admin", "PATCH", cnConn, obj{"vmwareUser": "boss", "vmwarePassword": "x"}, 200).
			tnBut("database.Connection", cnMix, "database.audit_logs.added.0.details.apiTokenChanged", cnMix, "proxmox", "Go has no new token to look for Ceph with."),
		tnSend("move an ESXi host without its password", "admin", "PATCH", esxi, obj{"baseUrl": "https://other.example"}, 200).tnBut("status", cnAsk, "body", "Follows from the status.", "database", "Follows from the status."),
		tnSend("rename an ESXi host at the same address", "admin", "PATCH", esxi, obj{"baseUrl": "{{pve}}/", "name": "x"}, 200).tnBut("database.Connection.removed.0.baseUrl", "Go refused to move it in the step before."),
		tnSend("add a Xen Orchestra", "admin", "POST", cnConns, obj{"name": "xo", "type": "xcpng", "baseUrl": "{{xen}}", "insecureTLS": true, "vmwareUser": "root", "vmwarePassword": cnXenPassword}, 201).tnSave("xo", "data.id").tnBefore(cnXen),
		tnSend("change it to a pool master with its password", "admin", "PATCH", cnConns+"/{{xo}}", obj{"subType": "xapi", "baseUrl": "10.0.0.5", "vmwarePassword": cnXenPassword}, 200),
	)
}
