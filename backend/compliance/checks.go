package compliance

import (
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// The results a check can have. No check answers "accepted": it takes the
// place of a failure whose risk was accepted.
const (
	pass     = "pass"
	fail     = "fail"
	warning  = "warning"
	skip     = "skip"
	accepted = "accepted"
)

// check is the result of one check.
type check struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Max      int    `json:"maxPoints"`
	Status   string `json:"status"`
	Earned   int    `json:"earned"`
	Entity   string `json:"entity,omitempty"`
	Details  string `json:"details,omitempty"`

	// Of an accepted risk: the acceptance, and what the check really found.
	Acceptance *approval `json:"acceptance,omitempty"`
	Raw        string    `json:"rawStatus,omitempty"`
}

// evidence is what was read from a connection. The values are as Proxmox gave
// them, because the checks compare them as loosely or strictly as Node does.
// Nobody changes it once it is collected: requests share it.
type evidence struct {
	firewall    object // nil when it was not read
	version     object
	nodes       []object
	details     map[string]nodeDetails // by node
	users       []object
	factors     []object
	resources   []object
	backupJobs  []object
	ha          []object
	replication []object
	pools       []object
	storages    []object // nil when not read
	guests      map[string]guestDetails
	shells      []shellNode // empty when no node was asked
}

type nodeDetails struct {
	subscription, repositories, firewall object
	certificates                         []object
}

type guestDetails struct {
	firewall object
	grouped  bool   // a rule names a security group
	config   object // nil when it was not read
}

func text(o object, key string) string { s, _ := o[key].(string); return s }

func isOne(v any) bool { return v == 1.0 }

func guestKey(r object) string {
	return loose.Text(r["node"]) + "/" + loose.Text(r["type"]) + "/" + loose.Text(r["vmid"])
}

// guestsOf returns the guests of the given kinds.
func (e *evidence) guestsOf(kinds ...string) []object {
	return where(e.resources, func(r object) bool { return slices.Contains(kinds, text(r, "type")) })
}

func (e *evidence) nodeNames() []string {
	names := make([]string, len(e.nodes))
	for i, n := range e.nodes {
		names[i] = text(n, "node")
	}
	return names
}

func where[T any](items []T, keep func(T) bool) []T {
	var kept []T
	for _, item := range items {
		if keep(item) {
			kept = append(kept, item)
		}
	}
	return kept
}

// some lists the first three names.
func some(names []string) string {
	if len(names) > 3 {
		return strings.Join(names[:3], ", ") + "..."
	}
	return strings.Join(names, ", ")
}

// result is what a check found.
type result struct {
	status  string
	earned  int
	entity  string
	details string
}

type definition struct {
	id, name, category, severity string
	points                       int
	run                          func(e *evidence, points int) result
}

func (d definition) judge(e *evidence) check {
	r := d.run(e, d.points)
	return check{ID: d.id, Name: d.name, Category: d.category, Severity: d.severity, Max: d.points, Status: r.status, Earned: r.earned, Entity: r.entity, Details: r.details}
}

func skipped(entity, details string) result { return result{skip, 0, entity, details} }

// either gives all points or none.
func either(ok bool, bad string, points int, entity, good, wrong string) result {
	if ok {
		return result{pass, points, entity, good}
	}
	return result{bad, 0, entity, wrong}
}

// share grades how many of the checked objects comply.
func share(part, all int, good, middling float64, points, half int) (string, int) {
	switch ratio := float64(part) / float64(all); {
	case ratio >= good:
		return pass, points
	case ratio >= middling:
		return warning, half
	}
	return fail, 0
}

const currentPVE = 8

// clusterChecks read the Proxmox API.
var clusterChecks = []definition{
	{"cluster_fw_enabled", "Cluster firewall enabled", "cluster", "high", 15, func(e *evidence, n int) result {
		return either(isOne(e.firewall["enable"]), fail, n, "Cluster", "Cluster firewall is enabled", "Cluster firewall is disabled — enable it in Datacenter > Firewall > Options")
	}},
	{"cluster_policy_in", "Inbound policy = DROP", "cluster", "high", 15, func(e *evidence, n int) result {
		return policy(e.firewall, "policy_in", "DROP", "Inbound", "set it to DROP", fail, n)
	}},
	{"cluster_policy_out", "Outbound policy = DROP", "cluster", "medium", 10, func(e *evidence, n int) result {
		return policy(e.firewall, "policy_out", "ACCEPT", "Outbound", "consider setting it to DROP", warning, n)
	}},
	{"pve_version", "PVE version up to date", "cluster", "medium", 10, func(e *evidence, n int) result {
		version := text(e.version, "version")
		major, _, _ := strings.Cut(version, ".")
		shown := version
		if shown == "" {
			shown = "unknown"
		}
		return either(leading(major, 10) >= currentPVE, warning, n, "PVE "+shown, "Running PVE "+version+" (current major)", fmt.Sprintf("Running PVE %s — consider upgrading to PVE %d.x", shown, currentPVE))
	}},
	{"node_subscriptions", "Valid subscriptions", "node", "medium", 10, subscriptions},
	{"apt_repo_consistency", "APT repository consistency", "node", "low", 5, repositories},
	{"tls_certificates", "Valid TLS certificates", "node", "high", 15, certificates},
	{"node_firewalls", "Node firewalls enabled", "node", "medium", 10, func(e *evidence, n int) result {
		all := len(e.nodes)
		off := where(e.nodeNames(), func(node string) bool { return !isOne(e.details[node].firewall["enable"]) })
		return perNode(all, off, fail, n, fmt.Sprintf("%d/%d nodes — firewall enabled", all, all), fmt.Sprintf("%d/%d nodes without firewall: %s", len(off), all, some(off)))
	}},
	{"root_tfa", "TFA for root@pam", "access", "critical", 20, func(e *evidence, n int) result {
		kind := ""
		if i := slices.IndexFunc(e.factors, func(f object) bool { return f["userid"] == "root@pam" }); i >= 0 {
			kind = text(e.factors[i], "type")
		}
		return either(kind != "" && kind != "none", fail, n, "root@pam", "root@pam has TFA ("+kind+")", "root@pam has no TFA — enable TOTP or WebAuthn")
	}},
	{"admins_tfa", "TFA for admin users", "access", "high", 15, func(e *evidence, n int) result {
		users := where(e.users, func(u object) bool { return u["enable"] != 0.0 && u["userid"] != "root@pam" })
		if len(users) == 0 {
			return skipped("Users", "No additional users found")
		}
		kinds := map[string]string{}
		for _, f := range e.factors {
			kinds[text(f, "userid")] = text(f, "type")
		}
		var without []string
		for _, u := range users {
			if kind := kinds[text(u, "userid")]; kind == "" || kind == "none" {
				without = append(without, text(u, "userid"))
			}
		}
		return either(len(without) == 0, fail, n, fmt.Sprintf("%d users", len(users)), fmt.Sprintf("All %d users have TFA", len(users)), fmt.Sprintf("%d/%d users without TFA: %s", len(without), len(users), some(without)))
	}},
	{"no_default_tokens", "No default API tokens", "access", "medium", 10, func(e *evidence, n int) result {
		all, suspect := 0, 0
		for _, u := range e.users {
			for _, token := range objects(u["tokens"]) {
				all++
				name := strings.ToLower(text(token, "tokenid"))
				if slices.ContainsFunc([]string{"test", "default", "tmp", "temp"}, func(word string) bool { return strings.Contains(name, word) }) {
					suspect++
				}
			}
		}
		return either(suspect == 0, warning, n, fmt.Sprintf("%d tokens", all), fmt.Sprintf("%d API tokens, none with suspicious names", all), fmt.Sprintf("Found %d token(s) with suspicious names (test, default, tmp)", suspect))
	}},
	{"vm_firewalls", "Firewall on all VMs", "vm", "high", 15, func(e *evidence, n int) result {
		checked, on, all := e.count(func(g guestDetails) bool { return isOne(g.firewall["enable"]) })
		if all == 0 {
			return skipped("VMs", "No VMs found")
		}
		return either(checked > 0 && on == checked, fail, n, vms(checked, all), fmt.Sprintf("All %d checked VMs have firewall enabled", on), fmt.Sprintf("%d VM(s) without firewall enabled", checked-on))
	}},
	{"vm_security_groups", "VMs have security groups", "vm", "medium", 10, func(e *evidence, n int) result {
		checked, with, all := e.count(func(g guestDetails) bool { return g.grouped })
		if all == 0 {
			return skipped("VMs", "No VMs found")
		}
		return either(checked > 0 && with == checked, warning, n, vms(checked, all), fmt.Sprintf("All %d checked VMs have security group rules", with), fmt.Sprintf("%d VM(s) without security group rules", checked-with))
	}},
	{"backup_schedule", "Backup jobs configured", "cluster", "high", 15, func(e *evidence, n int) result {
		jobs := len(e.activeJobs())
		return either(jobs > 0, fail, n, fmt.Sprintf("%d jobs", jobs), fmt.Sprintf("%d backup job(s) configured and enabled", jobs), "No backup jobs configured — create scheduled backups in Datacenter > Backup")
	}},
	{"backup_encryption", "Backups encrypted", "cluster", "medium", 10, backupEncryption},
	{"ha_enabled", "High availability configured", "cluster", "medium", 10, func(e *evidence, n int) result {
		return either(len(e.ha) > 0, warning, n, fmt.Sprintf("%d HA resources", len(e.ha)), fmt.Sprintf("%d HA resource(s) configured", len(e.ha)), "No HA resources configured — consider adding critical VMs to HA")
	}},
	{"storage_replication", "Storage replication configured", "cluster", "medium", 10, func(e *evidence, n int) result {
		jobs := len(where(e.replication, func(j object) bool { return !loose.Truthy(j["disable"]) }))
		return either(jobs > 0, warning, n, fmt.Sprintf("%d jobs", jobs), fmt.Sprintf("%d active replication job(s) configured", jobs), "No storage replication configured — consider replicating critical data")
	}},
	{"pool_isolation", "Resource pool isolation", "cluster", "medium", 10, func(e *evidence, n int) result {
		pools := len(where(e.pools, func(p object) bool { members, _ := p["members"].([]any); return len(members) > 0 }))
		return either(pools > 0, warning, n, fmt.Sprintf("%d pools", pools), fmt.Sprintf("%d resource pool(s) with assigned VMs", pools), "No resource pools configured — use pools to isolate workloads")
	}},
	{"vm_vlan_isolation", "VMs use VLAN isolation", "vm", "high", 15, func(e *evidence, n int) result {
		checked, with, all := e.configs([]string{"qemu", "lxc"}, func(config object) bool {
			for key, v := range config {
				if s, _ := v.(string); strings.HasPrefix(key, "net") && strings.Contains(s, "tag=") {
					return true
				}
			}
			return false
		})
		if checked == 0 {
			return noConfigs(all, "No VMs found")
		}
		status, earned := share(len(with), checked, 0.8, 0.5, n, 8)
		return result{status, earned, vms(checked, all), fmt.Sprintf("%d/%d VMs use VLAN tags for network isolation", len(with), checked)}
	}},
	{"vm_guest_agent", "QEMU guest agent enabled", "vm", "low", 5, func(e *evidence, n int) result {
		checked, with, all := e.configs([]string{"qemu"}, func(config object) bool {
			return loose.Truthy(config["agent"]) && strings.HasPrefix(loose.Text(config["agent"]), "1")
		})
		if checked == 0 {
			return noConfigs(all, "No QEMU VMs found")
		}
		status, earned := share(len(with), checked, 0.8, 0, n, 0)
		return result{status, earned, vms(checked, all), fmt.Sprintf("%d/%d QEMU VMs have guest agent enabled", len(with), checked)}
	}},
	{"vm_secure_boot", "UEFI boot enabled", "vm", "medium", 10, func(e *evidence, n int) result {
		checked, with, all := e.configs([]string{"qemu"}, func(config object) bool { return config["bios"] == "ovmf" || loose.Truthy(config["efidisk0"]) })
		if checked == 0 {
			return noConfigs(all, "No QEMU VMs found")
		}
		status, earned := share(len(with), checked, 0.7, 0.3, n, 5)
		return result{status, earned, vms(checked, all), fmt.Sprintf("%d/%d QEMU VMs use UEFI/secure boot", len(with), checked)}
	}},
	{"vm_no_usb_passthrough", "No USB/PCI passthrough", "vm", "high", 15, func(e *evidence, n int) result {
		checked, with, all := e.configs([]string{"qemu", "lxc"}, func(config object) bool {
			for key := range config {
				if passedThrough.MatchString(key) {
					return true
				}
			}
			return false
		})
		if checked == 0 {
			return noConfigs(all, "No VMs found")
		}
		return either(len(with) == 0, warning, n, vms(checked, all), "No VMs have USB/PCI passthrough devices", fmt.Sprintf("%d VM(s) with USB/PCI passthrough: %s", len(with), some(with)))
	}},
	{"vm_cpu_isolation", "CPU type isolation", "vm", "medium", 10, func(e *evidence, n int) result {
		checked, with, all := e.configs([]string{"qemu"}, func(config object) bool { return config["cpu"] == "host" })
		if checked == 0 {
			return noConfigs(all, "No QEMU VMs found")
		}
		if len(with) == 0 {
			return result{pass, n, vms(checked, all), fmt.Sprintf("All %d QEMU VMs use isolated CPU types", checked)}
		}
		return result{warning, 5, vms(checked, all), fmt.Sprintf("%d VM(s) use host CPU type (less isolation): %s", len(with), some(with))}
	}},
	{"vm_ip_filter", "VM IP filter enabled", "vm", "high", 15, func(e *evidence, n int) result {
		checked, with, all := e.count(func(g guestDetails) bool { return isOne(g.firewall["ipfilter"]) || g.firewall["ipfilter"] == true })
		switch {
		case all == 0:
			return skipped("VMs", "No VMs found")
		case checked == 0:
			return skipped("VMs", "No VM firewall data available")
		}
		status, earned := share(with, checked, 0.8, 0.5, n, 8)
		return result{status, earned, vms(checked, all), fmt.Sprintf("%d/%d VMs have IP filter enabled", with, checked)}
	}},
	{"least_privilege_users", "Least privilege access", "access", "medium", 10, func(e *evidence, n int) result {
		users := where(e.users, func(u object) bool { return u["enable"] != 0.0 })
		if len(users) == 0 {
			return skipped("Users", "No users found")
		}
		direct := len(where(users, func(u object) bool { return strings.HasSuffix(text(u, "userid"), "@pam") }))
		tooMany := direct > 3 || len(users) > 5 && float64(direct)/float64(len(users)) > 0.5
		return either(!tooMany, warning, n, fmt.Sprintf("%d users", len(users)), fmt.Sprintf("%d PAM user(s) out of %d total — access is properly segmented", direct, len(users)),
			fmt.Sprintf("%d/%d users have direct PAM access — consider using PVE or LDAP realms", direct, len(users)))
	}},
	{"node_firewall_logging", "Firewall logging enabled", "node", "low", 5, func(e *evidence, n int) result {
		silent := func(level any) bool { return !loose.Truthy(level) || level == "nolog" }
		off := where(e.nodeNames(), func(node string) bool {
			f := e.details[node].firewall
			return silent(f["log_level_in"]) && silent(f["log_level_out"])
		})
		return perNode(len(e.nodes), off, warning, n, fmt.Sprintf("All %d nodes have firewall logging enabled", len(e.nodes)), fmt.Sprintf("%d/%d nodes without firewall logging: %s", len(off), len(e.nodes), some(off)))
	}},
}

var passedThrough = regexp.MustCompile(`^(usb|hostpci)[0-9]+$`)

func vms(checked, all int) string { return fmt.Sprintf("%d/%d VMs checked", checked, all) }

func noConfigs(all int, none string) result {
	if all == 0 {
		return skipped("VMs", none)
	}
	return skipped("VMs", "No VM configs available")
}

// count tells how many guests have details, for how many of those ok holds,
// and how many guests there are.
func (e *evidence) count(ok func(guestDetails) bool) (checked, good, all int) {
	guests := e.guestsOf("qemu", "lxc")
	for _, r := range guests {
		if g, known := e.guests[guestKey(r)]; known {
			checked++
			if ok(g) {
				good++
			}
		}
	}
	return checked, good, len(guests)
}

// configs is count over the configurations that were read. It names the guests
// for which found holds.
func (e *evidence) configs(kinds []string, found func(config object) bool) (checked int, names []string, all int) {
	guests := e.guestsOf(kinds...)
	for _, r := range guests {
		config := e.guests[guestKey(r)].config
		if config == nil {
			continue
		}
		checked++
		if found(config) {
			name := text(r, "name")
			if name == "" {
				name = loose.Text(r["vmid"])
			}
			names = append(names, name)
		}
	}
	return checked, names, len(guests)
}

func (e *evidence) activeJobs() []object {
	return where(e.backupJobs, func(j object) bool { return j["enabled"] != 0.0 })
}

// policy judges a policy of the cluster firewall. Proxmox leaves out a policy
// that has its default.
func policy(firewall object, key, unset, direction, advice, bad string, points int) result {
	found := "unknown"
	if firewall != nil {
		found = strings.ToUpper(text(firewall, key))
		if found == "" {
			found = unset
		}
	}
	return either(found == "DROP" || found == "REJECT", bad, points, "Cluster", direction+" policy is "+found, direction+" policy is "+found+" — "+advice)
}

func perNode(all int, off []string, bad string, points int, good, wrong string) result {
	if all == 0 {
		return skipped("Nodes", "No nodes found")
	}
	return either(len(off) == 0, bad, points, fmt.Sprintf("%d nodes", all), good, wrong)
}

func subscribed(d nodeDetails) bool {
	status := text(d.subscription, "status")
	return status == "Active" || status == "active"
}

func subscriptions(e *evidence, points int) result {
	var without, levels []string
	for _, node := range e.nodeNames() {
		d := e.details[node]
		if !subscribed(d) {
			without = append(without, node)
			continue
		}
		level := text(d.subscription, "level")
		switch strings.ToLower(level) {
		case "c":
			level = "Community"
		case "b":
			level = "Basic"
		case "s":
			level = "Standard"
		case "p":
			level = "Premium"
		case "":
			level = "Unknown"
		}
		if !slices.Contains(levels, level) {
			levels = append(levels, level)
		}
	}
	all := len(e.nodes)
	return perNode(all, without, warning, points, fmt.Sprintf("%d/%d nodes — %s", all, all, strings.Join(levels, ", ")), fmt.Sprintf("%d/%d nodes without subscription: %s", len(without), all, some(without)))
}

// repositories finds nodes that use the enterprise repository without the
// subscription it needs.
func repositories(e *evidence, points int) result {
	enterprise := func(repos object) bool {
		for _, file := range objects(repos["files"]) {
			uris, _ := file["uris"].([]any)
			if loose.Truthy(file["enabled"]) && slices.ContainsFunc(uris, func(v any) bool {
				s, _ := v.(string)
				u, err := url.Parse(s)
				return err == nil && strings.HasSuffix("."+strings.ToLower(u.Hostname()), ".enterprise.proxmox.com")
			}) {
				return true
			}
		}
		return slices.ContainsFunc(objects(repos["standard-repos"]), func(r object) bool {
			return strings.Contains(text(r, "handle"), "enterprise") && isOne(r["status"])
		})
	}
	bad := where(e.nodeNames(), func(node string) bool {
		d := e.details[node]
		return !subscribed(d) && enterprise(d.repositories)
	})
	all := len(e.nodes)
	return perNode(all, bad, fail, points, fmt.Sprintf("%d/%d nodes — repositories consistent", all, all), fmt.Sprintf("%d node(s) with enterprise repo but no subscription: %s", len(bad), some(bad)))
}

// certificates looks at the certificate of the web interface. One that is self
// signed is named and costs no points, as in Node.
func certificates(e *evidence, points int) result {
	if len(e.nodes) == 0 {
		return skipped("Nodes", "No nodes found")
	}
	now := float64(time.Now().UnixMilli()) / 1000
	var expired []string
	soon, own := 0, 0
	for _, node := range e.nodeNames() {
		found := e.details[node].certificates
		if len(found) == 0 {
			continue
		}
		cert := found[0]
		if i := slices.IndexFunc(found, func(c object) bool {
			return c["filename"] == "pveproxy-ssl.pem" || c["filename"] == "/etc/pve/local/pveproxy-ssl.pem"
		}); i >= 0 {
			cert = found[i]
		}
		end, _ := cert["notafter"].(float64)
		switch {
		case end < now:
			expired = append(expired, node)
		case end < now+30*24*60*60:
			soon++
		case text(cert, "issuer") == text(cert, "subject"):
			own++
		}
	}
	r := result{pass, points, fmt.Sprintf("%d nodes", len(e.nodes)), ""}
	var parts []string
	if soon > 0 {
		r.status, r.earned = warning, 10
	}
	if len(expired) > 0 {
		r.status, r.earned = fail, 0
		parts = append(parts, fmt.Sprintf("%d expired: %s", len(expired), some(expired)))
	}
	if soon > 0 {
		parts = append(parts, fmt.Sprintf("%d expiring soon", soon))
	}
	if own > 0 {
		parts = append(parts, fmt.Sprintf("%d self-signed", own))
	}
	r.details = strings.Join(parts, ", ")
	if r.details == "" {
		r.details = fmt.Sprintf("%d/%d nodes — certificates valid", len(e.nodes), len(e.nodes))
	}
	return r
}

// backupEncryption looks for backups that are not encrypted. Proxmox encrypts
// only what goes to a Backup Server storage that has a key.
func backupEncryption(e *evidence, points int) result {
	jobs := e.activeJobs()
	if len(jobs) == 0 {
		return skipped("Backup jobs", "No enabled backup job")
	}
	if e.storages == nil {
		return skipped("Backup jobs", "Storage configuration could not be read")
	}
	or := func(o object, key, missing string) string {
		if o[key] == nil {
			return missing
		}
		return loose.Text(o[key])
	}
	var open []string
	for _, job := range jobs {
		var target object
		for _, s := range e.storages { // the last one counts, though names are unique
			if text(s, "storage") == text(job, "storage") {
				target = s
			}
		}
		reason := ""
		switch {
		case !loose.Truthy(job["storage"]):
			reason = "no target storage"
		case target == nil:
			reason = "unknown storage"
		case target["type"] != "pbs":
			reason = or(target, "type", "unknown") + " storage, not encrypted by Proxmox"
		case !loose.Truthy(target["encryption-key"]):
			reason = "PBS storage without encryption key"
		default:
			continue
		}
		open = append(open, or(job, "id", "job")+" -> "+or(job, "storage", "?")+" ("+reason+")")
	}
	shown := strings.Join(open[:min(5, len(open))], "; ")
	if len(open) > 5 {
		shown += fmt.Sprintf("; +%d more", len(open)-5)
	}
	return either(len(open) == 0, fail, points, fmt.Sprintf("%d jobs", len(jobs)), fmt.Sprintf("All %d enabled backup job(s) write to an encrypted Proxmox Backup Server storage", len(jobs)),
		fmt.Sprintf("%d of %d enabled backup job(s) write unencrypted backups: %s", len(open), len(jobs), shown))
}

// allChecks are the checks in the order they run.
var allChecks = slices.Concat(clusterChecks, shellChecks)

// checkNames are their ids.
var checkNames = func() (names []string) {
	for _, d := range allChecks {
		names = append(names, d.id)
	}
	return names
}()

// runAll runs every check.
func runAll(e *evidence) []check {
	var found []check
	for _, d := range allChecks {
		found = append(found, d.judge(e))
	}
	return found
}

// weighted is a check with the weight a profile gives it.
type weighted struct {
	check
	Weight    float64 `json:"weight"`
	Max       int     `json:"weightedMaxPoints"`
	Earned    int     `json:"weightedEarned"`
	Control   string  `json:"controlRef,omitempty"`
	Framework string  `json:"frameworkCategory,omitempty"`
}

// runProfile runs the checks a profile switches on, in its order. A weight
// counts from a half to two.
func runProfile(e *evidence, checks []profileCheck) []weighted {
	found := []weighted{}
	for _, wanted := range checks {
		i := slices.IndexFunc(allChecks, func(d definition) bool { return d.id == wanted.Check })
		if wanted.Enabled == 0 || i < 0 {
			continue
		}
		w := weighted{check: allChecks[i].judge(e), Weight: max(0.5, min(2, wanted.Weight))}
		w.Max, w.Earned = round(float64(w.check.Max)*w.Weight), round(float64(w.check.Earned)*w.Weight)
		if wanted.Control != nil {
			w.Control = *wanted.Control
		}
		if wanted.Category != nil {
			w.Framework = *wanted.Category
		}
		found = append(found, w)
	}
	return found
}

func round(x float64) int { return int(math.Floor(x + 0.5)) }

// score sums up checks. A skipped check and an accepted risk do not count.
type score struct {
	Score    int    `json:"score"`
	Earned   int    `json:"earned"`
	Max      int    `json:"maxApplicable"`
	Total    int    `json:"total"`
	Passed   int    `json:"passed"`
	Failed   int    `json:"failed"`
	Warnings int    `json:"warnings"`
	Skipped  int    `json:"skipped"`
	Accepted int    `json:"accepted"`
	Critical int    `json:"critical"`
	Color    string `json:"color"`
}

func (s *score) add(c check, earned, most int) {
	s.Total++
	switch c.Status {
	case skip:
		s.Skipped++
		return
	case accepted:
		s.Accepted++
		return
	case pass:
		s.Passed++
	case warning:
		s.Warnings++
	case fail:
		s.Failed++
		if c.Severity == "critical" {
			s.Critical++
		}
	}
	s.Earned, s.Max = s.Earned+earned, s.Max+most
}

func (s *score) finish() score {
	if s.Max > 0 {
		s.Score = round(float64(s.Earned) / float64(s.Max) * 100)
	}
	switch {
	case s.Score >= 80:
		s.Color = "success"
	case s.Score >= 50:
		s.Color = "warning"
	default:
		s.Color = "error"
	}
	return *s
}

func sum(checks []check) score {
	var s score
	for _, c := range checks {
		s.add(c, c.Earned, c.Max)
	}
	return s.finish()
}
