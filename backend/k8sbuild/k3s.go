package k8sbuild

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// The scripts that run as root on the machines. What is secret comes as input.
var (
	// settle waits for the first start to end, and keeps cloud-init from another
	// one: it would make new host keys and take the settings back.
	settle = nodessh.Script{Name: "pxc-settle", Text: `set -eu
timeout 600 cloud-init status --wait >/dev/null 2>&1 || true
touch /etc/cloud/cloud-init.disabled
hostname`}

	// fetch downloads k3s ($1) and compares it with its checksum ($2).
	fetch = nodessh.Script{Name: "pxc-fetch", Text: `set -eu
bin=/usr/local/bin/k3s
new=$bin.new
[ "$(uname -m)" = x86_64 ] || { echo "the machine is not x86-64" >&2; exit 1; }
if [ -x "$bin" ] && echo "$2  $bin" | sha256sum -c --status; then echo present; exit 0; fi
trap 'rm -f "$new"' EXIT
curl -fsSL --proto '=https' --retry 3 --max-time 900 -o "$new" "$1"
echo "$2  $new" | sha256sum -c --status || { echo "the download does not have the checksum of the release" >&2; exit 1; }
chmod 0755 "$new"
mv "$new" "$bin"
for tool in kubectl crictl ctr; do [ -e "/usr/local/bin/$tool" ] || ln -s k3s "/usr/local/bin/$tool"; done
echo installed`}

	// write puts its input into a file ($1) that only root can read.
	write = nodessh.Script{Name: "pxc-write", Text: `set -eu
umask 077
mkdir -p "$(dirname "$1")"
cat > "$1.new"
mv "$1.new" "$1"`}

	// drop deletes files.
	drop = nodessh.Script{Name: "pxc-drop", Text: `rm -f "$@"`}

	// start makes a service ($1) from the unit in its input and starts it. It does
	// not wait, because a server is only ready when the others are.
	start = nodessh.Script{Name: "pxc-start", Text: `set -eu
cat > "/etc/systemd/system/$1.service"
systemctl daemon-reload
systemctl enable "$1" >/dev/null 2>&1
systemctl --no-block restart "$1"`}

	restart = nodessh.Script{Name: "pxc-restart", Text: `systemctl --no-block restart "$1"`}

	stop = nodessh.Script{Name: "pxc-stop", Text: `systemctl stop "$1"`}

	// logs prints what a service ($1) said last.
	logs = nodessh.Script{Name: "pxc-logs", Text: `journalctl -u "$1" -n 8 --no-pager -o cat`}

	kubectl = nodessh.Script{Name: "pxc-kubectl", Text: `exec /usr/local/bin/k3s kubectl "$@"`}

	readToken = nodessh.Script{Name: "pxc-token", Text: `cat /var/lib/rancher/k3s/server/token`}

	readCA = nodessh.Script{Name: "pxc-ca", Text: `cat /var/lib/rancher/k3s/server/tls/server-ca.crt`}

	snapshot = nodessh.Script{Name: "pxc-snapshot", Text: `exec /usr/local/bin/k3s etcd-snapshot save --name "$1" 2>&1`}

	unsnapshot = nodessh.Script{Name: "pxc-unsnapshot", Text: `exec /usr/local/bin/k3s etcd-snapshot delete "$1" 2>&1`}

	// reset puts etcd back on a snapshot ($1), with this server as the only one. Its
	// input says whether it is in S3, with the way there.
	reset = nodessh.Script{Name: "pxc-reset", Text: `set -eu
extra=/etc/rancher/k3s/config.yaml.d/zz-pxc-restore.yaml
trap 'rm -f "$extra"' EXIT
umask 077
mkdir -p "$(dirname "$extra")"
cat > "$extra"
systemctl stop k3s 2>/dev/null || true
how=0
out=$(/usr/local/bin/k3s server --cluster-reset "--cluster-reset-restore-path=$1" 2>&1) || how=$?
printf '%s\n' "$out" | tail -n 5
exit "$how"`}

	// forget empties the database of a server, so that it joins again.
	forget = nodessh.Script{Name: "pxc-forget", Text: `set -eu
systemctl stop k3s
rm -rf /var/lib/rancher/k3s/server/db`}
)

// tasks say what a script does, for the message when it fails.
var tasks = map[string]string{
	settle.Name: "end its first start", fetch.Name: "get k3s", write.Name: "write a file", drop.Name: "delete a file", start.Name: "start k3s", restart.Name: "restart k3s", stop.Name: "stop k3s",
	logs.Name: "read the log of k3s", kubectl.Name: "change the cluster", readToken.Name: "read the token of the cluster", readCA.Name: "read the certificate of the cluster",
	snapshot.Name: "take a snapshot", unsnapshot.Name: "delete the snapshot", reset.Name: "restore the snapshot", forget.Name: "empty its database", running.Name: "look at k3s",
}

const (
	configFile = "/etc/rancher/k3s/config.yaml"
	etcdFile   = "/etc/rancher/k3s/config.yaml.d/etcd.yaml"
	vipFile    = "/var/lib/rancher/k3s/server/manifests/pxc-kube-vip.yaml"
)

// service is what k3s is called on a machine.
func (m *machine) service() string {
	if m.Role == server {
		return "k3s"
	}
	return "k3s-agent"
}

func (m *machine) unit() string {
	kind, how := "notify", "server"
	if m.Role != server {
		kind, how = "exec", "agent"
	}
	return `[Unit]
Description=Lightweight Kubernetes, set up by ProxCenter
Documentation=https://docs.k3s.io
Wants=network-online.target
After=network-online.target

[Install]
WantedBy=multi-user.target

[Service]
Type=` + kind + `
EnvironmentFile=-/etc/default/%N
KillMode=process
Delegate=yes
User=root
LimitNOFILE=1048576
LimitNPROC=infinity
LimitCORE=infinity
TasksMax=infinity
TimeoutStartSec=0
Restart=always
RestartSec=5s
ExecStartPre=-/sbin/modprobe br_netfilter
ExecStartPre=-/sbin/modprobe overlay
ExecStart=/usr/local/bin/k3s ` + how + "\n"
}

// config is the configuration of k3s on a machine. JSON is YAML too, and needs no
// thought about quotes.
func (s *site) config(m *machine) (string, error) {
	first := s.servers()[0]
	c := map[string]any{"token": s.secrets.Token, "node-name": m.Name, "node-ip": m.Address}
	if m.Role == server {
		names := []string{}
		if s.layout.VIP != "" {
			names = append(names, s.layout.VIP)
		}
		for _, one := range s.servers() {
			names = append(names, one.Address)
		}
		c["tls-san"], c["write-kubeconfig-mode"], c["cluster-cidr"], c["service-cidr"] = names, "0600", s.layout.Pods, s.layout.Services
		if len(s.layout.Disable) > 0 {
			c["disable"] = s.layout.Disable
		}
	}
	if m == first {
		c["cluster-init"] = true // with etcd, also for a single server
	} else {
		at := first.Address
		if s.layout.VIP != "" {
			at = s.layout.VIP
		}
		c["server"] = "https://" + at + ":6443"
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	return string(raw) + "\n", err
}

// set installs k3s on a machine and starts it.
func (s *site) set(o *onMachine) error {
	if err := s.prepare(o); err != nil {
		return err
	}
	_, err := o.do(start, o.unit(), o.service())
	return err
}

// prepare puts k3s and its configuration on a machine.
func (s *site) prepare(o *onMachine) error {
	if out, err := o.do(fetch, "", releaseAt(s.layout.Version, "k3s"), s.layout.Sum); err != nil {
		return err
	} else if strings.TrimSpace(out) == "installed" {
		s.Say("%s has k3s %s, with the checksum of the release.", o.Name, s.layout.Version)
	}
	config, err := s.config(o.machine)
	if err != nil {
		return err
	}
	if _, err := o.do(write, config, configFile); err != nil {
		return err
	}
	if s.layout.VIP != "" && o.Role == server {
		if _, err := o.do(write, vipManifest(s.layout.VIP), vipFile); err != nil {
			return err
		}
	}
	return nil
}

// first starts k3s on the first server, and takes the token with which the others
// can tell that they join the right cluster.
func (s *site) first() error {
	m := s.servers()[0]
	return s.on(m, func(o *onMachine) error {
		if m.State != joined {
			if err := s.set(o); err != nil {
				return err
			}
			if err := s.up(o, m.Name); err != nil {
				return err
			}
			m.State = joined
			if err := s.save(m); err != nil {
				return err
			}
		}
		return s.fullToken(o)
	})
}

// fullToken stores the token of the running cluster, which has the hash of its
// authority in it.
func (s *site) fullToken(o *onMachine) error {
	token, err := o.do(readToken, "")
	if err != nil {
		return err
	}
	if token = strings.TrimSpace(token); !strings.HasPrefix(token, "K10") {
		return errors.New("k3s has no token to join with")
	}
	s.Hide(token)
	if token == s.secrets.Token {
		return nil
	}
	s.secrets.Token = token
	sealed, err := seal(s.Call, s.secrets)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(s.Through(), `UPDATE k8s_builds SET secret_enc = $2 WHERE id = $1`, s.build, sealed)
	return err
}

// up waits until a node is ready, as a server tells.
func (s *site) up(o *onMachine, node string) error {
	var last string
	err := s.Until(15*time.Minute, s.net.Pause, node+" was not ready", func() (bool, error) {
		out, err := o.do(kubectl, "", "get", "node", node, "-o", "json")
		if err != nil {
			last = err.Error()
			return false, nil
		}
		n, err := k8s.Decode([]byte(out))
		if err != nil {
			last = err.Error()
			return false, nil
		}
		last = "it is not ready yet"
		return nodeReady(n), nil
	})
	if err != nil && s.Check() == nil {
		return fmt.Errorf("%w: %s", err, last)
	}
	if err == nil {
		s.Say("The node %s is ready.", node)
	}
	return err
}

func nodeReady(n any) bool {
	return slices.ContainsFunc(k8s.Items(n, "status", "conditions"), func(c any) bool { return k8s.Text(c, "type") == "Ready" && k8s.Text(c, "status") == "True" })
}

// join lets machines join the cluster, servers first and one at a time.
func (s *site) join(all []*machine) error {
	first := s.servers()[0]
	for _, m := range all {
		if m.State == joined {
			continue
		}
		if err := s.Check(); err != nil {
			return err
		}
		if err := s.on(m, s.set); err != nil {
			return err
		}
		err := s.on(first, func(o *onMachine) error { return s.up(o, m.Name) })
		if err != nil {
			if s.Check() == nil {
				_ = s.on(m, func(o *onMachine) error {
					out, err := o.do(logs, "", m.service())
					s.Warn("k3s on %s said last: %s", m.Name, strings.TrimSpace(out))
					return err
				})
			}
			return err
		}
		m.State = joined
		if err := s.save(m); err != nil {
			return err
		}
	}
	return nil
}

// account is who ProxCenter is in a cluster that it built.
const account = "proxcenter"

const accountManifest = `{"apiVersion":"v1","kind":"List","items":[
{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"proxcenter","namespace":"kube-system","labels":{"app.kubernetes.io/managed-by":"proxcenter"}}},
{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"proxcenter","labels":{"app.kubernetes.io/managed-by":"proxcenter"}},
 "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"ServiceAccount","name":"proxcenter","namespace":"kube-system"}]},
{"apiVersion":"v1","kind":"Secret","type":"kubernetes.io/service-account-token","metadata":{"name":"proxcenter","namespace":"kube-system","labels":{"app.kubernetes.io/managed-by":"proxcenter"},"annotations":{"kubernetes.io/service-account.name":"proxcenter"}}}
]}
`

func decode(text string) string {
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	return string(raw)
}

const vipImage = "ghcr.io/kube-vip/kube-vip:v1.3.3"

// vipManifest gives the servers a shared address with kube-vip, which only looks
// after that address and not after Services. The rules of its account are those of
// https://kube-vip.io/manifests/rbac.yaml.
func vipManifest(address string) string {
	env := []any{}
	for _, e := range [][2]string{{"vip_arp", "true"}, {"port", "6443"}, {"vip_subnet", "32"}, {"cp_enable", "true"}, {"cp_namespace", "kube-system"}, {"svc_enable", "false"},
		{"vip_leaderelection", "true"}, {"vip_leasename", "plndr-cp-lock"}, {"vip_leaseduration", "5"}, {"vip_renewdeadline", "3"}, {"vip_retryperiod", "1"}, {"address", address}} {
		env = append(env, k8s.Object{"name": e[0], "value": e[1]})
	}
	env = append(env, k8s.Object{"name": "vip_nodename", "valueFrom": k8s.Object{"fieldRef": k8s.Object{"fieldPath": "spec.nodeName"}}})
	meta := func(name string, namespaced bool) k8s.Object {
		m := k8s.Object{"name": name, "labels": k8s.Object{"app.kubernetes.io/name": "kube-vip", k8s.ManagedBy: "proxcenter"}}
		if namespaced {
			m["namespace"] = "kube-system"
		}
		return m
	}
	rule := func(group, verbs string, resources ...any) k8s.Object {
		all := []any{}
		for v := range strings.FieldsSeq(verbs) {
			all = append(all, v)
		}
		return k8s.Object{"apiGroups": []any{group}, "resources": resources, "verbs": all}
	}
	const rbac = "rbac.authorization.k8s.io"
	labels := k8s.Object{"app.kubernetes.io/name": "kube-vip"}
	var out strings.Builder
	for _, o := range []k8s.Object{
		{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta("kube-vip", true)},
		{"apiVersion": rbac + "/v1", "kind": "ClusterRole", "metadata": meta("system:kube-vip-role", false), "rules": []any{
			rule("", "update", "services/status"), rule("", "list get watch update", "services", "endpoints"), rule("", "list get watch update patch", "nodes"),
			rule("coordination.k8s.io", "list get watch update create", "leases"), rule("discovery.k8s.io", "list get watch update", "endpointslices"), rule("", "list", "pods"),
		}},
		{"apiVersion": rbac + "/v1", "kind": "ClusterRoleBinding", "metadata": meta("system:kube-vip-binding", false), "roleRef": k8s.Object{"apiGroup": rbac, "kind": "ClusterRole", "name": "system:kube-vip-role"},
			"subjects": []any{k8s.Object{"kind": "ServiceAccount", "name": "kube-vip", "namespace": "kube-system"}}},
		{"apiVersion": "apps/v1", "kind": "DaemonSet", "metadata": meta("kube-vip", true), "spec": k8s.Object{"selector": k8s.Object{"matchLabels": labels}, "template": k8s.Object{"metadata": k8s.Object{"labels": labels}, "spec": k8s.Object{
			"hostNetwork": true, "serviceAccountName": "kube-vip", "priorityClassName": "system-node-critical",
			"affinity": k8s.Object{"nodeAffinity": k8s.Object{"requiredDuringSchedulingIgnoredDuringExecution": k8s.Object{"nodeSelectorTerms": []any{
				k8s.Object{"matchExpressions": []any{k8s.Object{"key": "node-role.kubernetes.io/control-plane", "operator": "Exists"}}}}}}},
			"tolerations": []any{k8s.Object{"operator": "Exists", "effect": "NoSchedule"}, k8s.Object{"operator": "Exists", "effect": "NoExecute"}},
			"containers": []any{k8s.Object{"name": "kube-vip", "image": vipImage, "args": []any{"manager"}, "env": env,
				"securityContext": k8s.Object{"allowPrivilegeEscalation": false, "capabilities": k8s.Object{"add": []any{"NET_ADMIN", "NET_RAW"}, "drop": []any{"ALL"}}}}},
		}}}},
	} {
		raw, _ := json.Marshal(o)
		out.WriteString("---\n" + string(raw) + "\n")
	}
	return out.String()
}
