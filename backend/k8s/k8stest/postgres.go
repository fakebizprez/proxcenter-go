package k8stest

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Healthy is the phase of a database that has everything it asks for.
const Healthy = "Cluster in healthy state"

const (
	cnpg    = "/apis/postgresql.cnpg.io/v1/namespaces/"
	barman  = "/apis/barmancloud.cnpg.io/v1/namespaces/"
	member  = "cnpg.io/cluster" // the label of all that belongs to a database
	volumes = "/api/v1/persistentvolumes/"
)

// Postgres plays the operator CloudNativePG, its backup plugin and MetalLB in a
// Server. As soon as a Cluster is written, it has volumes, instances, an
// authority and an address, and its log goes to the bucket. Everything happens
// within the request that asks for it. Use Rest to see what is there before.
//
// It recovers a Cluster only when the bucket has a backup of its source, and not to a
// time after what Wrote was told.
type Postgres struct {
	s         *Server
	bucket    *Bucket
	addresses []string
	resting   bool
	broken    string          // why backups fail
	lost      map[string]bool // nodes
	stays     map[string]bool // claims whose volume outlives them
	wrote     map[string]time.Time
	known     map[string]*database
}

type database struct {
	uid, primary, password string
	source                 string // the folder whose backup it began with, and the time
	serial, restarts       int
	settings               string           // a change of these restarts it
	full                   map[string]int64 // the size of each claim that has no room
}

// Postgres starts the operator. MetalLB hands out the addresses. The server must be
// Live.
func (s *Server) Postgres(b *Bucket, addresses ...string) *Postgres {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.operator = &Postgres{s: s, bucket: b, addresses: addresses, lost: map[string]bool{}, stays: map[string]bool{}, wrote: map[string]time.Time{}, known: map[string]*database{}}
	return s.operator
}

func (p *Postgres) change(f func()) {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	f()
	p.work()
}

// Rest stops the operator, or lets it go on.
func (p *Postgres) Rest(on bool) { p.change(func() { p.resting = on }) }

// BreakBackups makes every backup fail, and the log too. An empty text ends that.
func (p *Postgres) BreakBackups(why string) { p.change(func() { p.broken = why }) }

// Lose takes a node away with all that runs on it, and Return gives it back.
func (p *Postgres) Lose(node string)   { p.change(func() { p.lost[node] = true }) }
func (p *Postgres) Return(node string) { p.change(func() { delete(p.lost, node) }) }

// Stays keeps the volume of a claim when the claim goes.
func (p *Postgres) Stays(claim string) { p.change(func() { p.stays[claim] = true }) }

// Fill leaves no room on the disks of a database, until each claim has grown.
func (p *Postgres) Fill(name string) {
	p.change(func() {
		for path, d := range p.known {
			if strings.HasSuffix(path, "/"+name) {
				d.full = map[string]int64{}
				for _, c := range p.claims(path) {
					d.full[c] = gib(p.s.objects[c])
				}
			}
		}
	})
}

// Wrote says when something was last written into a database. PostgreSQL recovers to no
// later time, because it finds nothing there to stop at.
func (p *Postgres) Wrote(name string, at time.Time) { p.change(func() { p.wrote[name] = at }) }

// Source returns the folder whose backup a database began with, and up to when, or "".
func (p *Postgres) Source(name string) string { return p.look(name).source }

// Password returns the password that a database takes now.
func (p *Postgres) Password(name string) string { return p.look(name).password }

// Restarts returns how often a change made a database start again.
func (p *Postgres) Restarts(name string) int { return p.look(name).restarts }

func (p *Postgres) look(name string) database {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	for path, d := range p.known {
		if strings.HasSuffix(path, "/"+name) {
			return *d
		}
	}
	return database{}
}

func at(v any, path ...string) any {
	for _, key := range path {
		o, _ := v.(object)
		v = o[key]
	}
	return v
}

func text(v any, path ...string) string { s, _ := at(v, path...).(string); return s }

func items(v any, path ...string) []any { l, _ := at(v, path...).([]any); return l }

// size reads a quantity in GiB.
func size(v any) int64 {
	s, _ := v.(string)
	unit := int64(1)
	if strings.HasSuffix(s, "Ti") {
		unit = 1024
	}
	n, _ := strconv.ParseInt(strings.TrimRight(s, "GTi"), 10, 64)
	return n * unit
}

func gib(claim object) int64 { return size(at(claim, "spec", "resources", "requests", "storage")) }

// refuses is what the webhook of the operator says about a change.
func (p *Postgres) refuses(path string, was, now object) string {
	if strings.HasPrefix(path, cnpg) && strings.Contains(path, "/clusters/") && size(at(now, "spec", "storage", "size")) < size(at(was, "spec", "storage", "size")) {
		return "can't shrink existing storage"
	}
	return ""
}

func (p *Postgres) paths(before, between string) (out []string) {
	for path := range p.s.objects {
		if strings.HasPrefix(path, before) && strings.Contains(path, between) {
			out = append(out, path)
		}
	}
	slices.Sort(out)
	return out
}

// work does whatever is left to do.
func (p *Postgres) work() {
	if p.resting {
		return
	}
	for path, d := range p.known {
		if text(p.s.objects[path], "metadata", "uid") != d.uid {
			delete(p.known, path)
		}
	}
	for _, path := range p.paths(cnpg, "/clusters/") {
		p.cluster(path, p.s.objects[path])
	}
	for _, path := range p.paths(cnpg, "/scheduledbackups/") {
		p.schedule(path, p.s.objects[path])
	}
	for _, path := range p.paths(cnpg, "/backups/") {
		p.backup(path, p.s.objects[path])
	}
	for _, path := range p.paths(volumes, "") {
		ref := at(p.s.objects[path], "spec", "claimRef")
		claim := "/api/v1/namespaces/" + text(ref, "namespace") + "/persistentvolumeclaims/" + text(ref, "name")
		if name := text(ref, "name"); text(p.s.objects[claim], "metadata", "uid") != text(ref, "uid") && !p.stays[name] {
			delete(p.s.objects, path)
		}
	}
	p.announce()
}

// announce gives each Service that asks for it an address of its own.
func (p *Postgres) announce() {
	taken := map[string]bool{}
	var wait []object
	for _, path := range p.paths("/api/v1/namespaces/", "/services/") {
		o := p.s.objects[path]
		if text(o, "spec", "type") != "LoadBalancer" {
			continue
		}
		if have := items(o, "status", "loadBalancer", "ingress"); len(have) > 0 {
			taken[text(have[0], "ip")] = true
			continue
		}
		wait = append(wait, o)
	}
	for _, o := range wait {
		wanted := text(o, "metadata", "annotations", "metallb.io/loadBalancerIPs")
		i := slices.IndexFunc(p.addresses, func(a string) bool { return !taken[a] && (wanted == "" || a == wanted) })
		if i < 0 {
			continue
		}
		taken[p.addresses[i]] = true
		o["status"] = object{"loadBalancer": object{"ingress": []any{object{"ip": p.addresses[i]}}}}
	}
}

func split(path string) (space, name string) {
	parts := strings.Split(path, "/")
	return parts[5], parts[7]
}

// claims returns the paths of the claims of a database, the oldest first.
func (p *Postgres) claims(cluster string) []string {
	space, name := split(cluster)
	out := slices.DeleteFunc(p.paths("/api/v1/namespaces/"+space+"/persistentvolumeclaims/", ""), func(c string) bool { return text(p.s.objects[c], "metadata", "labels", member) != name })
	slices.SortFunc(out, func(a, b string) int { return len(a) - len(b) })
	return out
}

// store returns where the plugin of a database writes, or why it cannot.
func (p *Postgres) store(space, server string, plugin any) (prefix, problem string) {
	name := text(plugin, "parameters", "barmanObjectName")
	o := p.s.objects[barman+space+"/objectstores/"+name]
	folder, ours := strings.CutPrefix(text(o, "spec", "configuration", "destinationPath"), "s3://backups/")
	if o == nil || !ours {
		return "", "the object store " + name + " cannot be used"
	}
	for _, key := range []string{"accessKeyId", "secretAccessKey"} {
		if ref := at(o, "spec", "configuration", "s3Credentials", key); ref != nil && text(p.s.objects["/api/v1/namespaces/"+space+"/secrets/"+text(ref, "name")], "data", text(ref, "key")) == "" {
			return "", "there is no key " + text(ref, "key") + " in the Secret " + text(ref, "name")
		}
	}
	if other := text(plugin, "parameters", "serverName"); other != "" {
		server = other
	}
	return folder + "/" + server, ""
}

// sourced looks for the backup that a database begins with. why is what the job of the
// operator logs before it fails.
func (p *Postgres) sourced(space string, o object) (from, why string) {
	source := text(o, "spec", "bootstrap", "recovery", "source")
	for _, e := range items(o, "spec", "externalClusters") {
		if source == "" || text(e, "name") != source {
			continue
		}
		prefix, problem := p.store(space, source, at(e, "plugin"))
		if problem != "" || !slices.ContainsFunc(p.bucket.Keys(), func(k string) bool { return strings.HasPrefix(k, prefix+"/base/") }) {
			return "", "no target backup found"
		}
		until := text(o, "spec", "bootstrap", "recovery", "recoveryTarget", "targetTime")
		if t, err := time.Parse(time.RFC3339, until); until != "" && (err != nil || !p.wrote[source].IsZero() && t.After(p.wrote[source])) {
			return "", "recovery ended before configured recovery target was reached"
		}
		return strings.TrimSpace(prefix + " " + until), ""
	}
	return "", ""
}

func (p *Postgres) cluster(path string, o object) {
	space, name := split(path)
	uid := text(o, "metadata", "uid")
	d := p.known[path]
	if d == nil {
		d = &database{uid: uid}
		p.known[path] = d
	}
	status := object{}
	maps.Copy(status, func() object { m, _ := o["status"].(object); return m }())
	o["status"] = status
	waits := func(phase, why string) { status["phase"], status["phaseReason"] = phase, why }
	core := "/api/v1/namespaces/" + space + "/"
	inherited, _ := at(o, "spec", "inheritedMetadata", "labels").(object)
	owned := func(labels object) object {
		maps.Copy(labels, inherited)
		labels[member] = name
		return object{"labels": labels, "ownerReferences": []any{object{"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster", "name": name, "uid": uid, "controller": true}}}
	}

	for claim, was := range d.full {
		if gib(p.s.objects[claim]) > was {
			delete(d.full, claim)
		}
	}
	if len(d.full) > 0 {
		waits("Not enough disk space", "Insufficient disk space detected in one or more pods is preventing PostgreSQL from running.")
		status["readyInstances"] = 0
		return
	}
	var plugin any
	for _, one := range items(o, "spec", "plugins") {
		if text(one, "name") == "barman-cloud.cloudnative-pg.io" {
			plugin = one
		}
	}
	prefix, problem := p.store(space, name, plugin)
	if plugin != nil && problem != "" {
		waits("Cluster cannot proceed to reconciliation due to an error while interacting with plugins", problem)
		return
	}
	way := "initdb"
	if at(o, "spec", "bootstrap", "recovery") != nil {
		way = "recovery"
	}
	login := p.s.objects[core+"secrets/"+text(o, "spec", "bootstrap", way, "secret", "name")]
	if d.primary == "" {
		from, why := p.sourced(space, o)
		if job := core + "pods/" + name + "-1-full-recovery-x"; why != "" {
			p.s.keep(job, object{"kind": "Pod", "apiVersion": "v1", "metadata": owned(object{"cnpg.io/jobRole": "full-recovery"}), "status": object{"phase": "Failed"}})
			p.s.logs[job+"/log"] = `{"level":"info","logger":"postgres","msg":"record","record":{"error_severity":"FATAL","message":"` + why + `"}}`
		}
		if d.source = from; login == nil || why != "" {
			waits("Setting up primary", "Creating primary instance "+name+"-1")
			return
		}
	}
	if d.primary == "" || text(login, "metadata", "labels", "cnpg.io/reload") == "true" {
		raw, _ := base64.StdEncoding.DecodeString(text(login, "data", "password"))
		d.password = string(raw)
	}

	// The volumes.
	want, _ := at(o, "spec", "instances").(float64)
	for len(p.claims(path)) < int(want) {
		d.serial++
		instance := name + "-" + strconv.Itoa(d.serial)
		if d.primary == "" {
			d.primary = instance
		}
		p.s.keep(core+"persistentvolumeclaims/"+instance, object{"kind": "PersistentVolumeClaim", "apiVersion": "v1", "metadata": owned(object{"cnpg.io/instanceName": instance, "cnpg.io/pvcRole": "PG_DATA"}),
			"spec": object{"accessModes": []any{"ReadWriteOnce"}, "storageClassName": text(o, "spec", "storage", "storageClass"), "resources": object{"requests": object{"storage": at(o, "spec", "storage", "size")}}}})
	}
	claims := p.claims(path)
	for i := len(claims) - 1; len(claims) > int(want); i-- {
		if instance := claims[i][strings.LastIndex(claims[i], "/")+1:]; instance != d.primary {
			delete(p.s.objects, claims[i])
			delete(p.s.objects, core+"pods/"+instance)
			claims = slices.Delete(claims, i, i+1)
		}
	}
	for _, c := range claims {
		claim := p.s.objects[c]
		if wanted := at(o, "spec", "storage", "size"); size(wanted) > gib(claim) {
			claim["spec"].(object)["resources"] = object{"requests": object{"storage": wanted}}
		}
		id := text(claim, "metadata", "uid")
		claim["spec"].(object)["volumeName"] = "pvc-" + id
		capacity := object{"storage": at(claim, "spec", "resources", "requests", "storage")}
		claim["status"] = object{"phase": "Bound", "capacity": capacity}
		p.s.keep(volumes+"pvc-"+id, object{"kind": "PersistentVolume", "apiVersion": "v1", "spec": object{"capacity": capacity, "storageClassName": at(claim, "spec", "storageClassName"), "persistentVolumeReclaimPolicy": "Delete",
			"claimRef": object{"namespace": space, "name": text(claim, "metadata", "name"), "uid": id}}})
	}

	// The instances.
	settings, _ := json.Marshal([]any{at(o, "spec", "imageName"), at(o, "spec", "resources"), at(o, "spec", "affinity"), at(o, "spec", "topologySpreadConstraints"),
		at(o, "spec", "postgresql", "parameters", "shared_buffers"), at(o, "spec", "postgresql", "parameters", "max_connections")})
	if d.settings != "" && d.settings != string(settings) {
		d.restarts++
	}
	d.settings = string(settings)
	names, ready := p.instances(core, claims, o, owned)
	if !slices.Contains(ready, d.primary) && len(ready) > 0 {
		d.primary = ready[0]
	}
	for _, instance := range names {
		role := "replica"
		if instance == d.primary {
			role = "primary"
		}
		p.s.objects[core+"pods/"+instance]["metadata"].(object)["labels"].(object)["cnpg.io/instanceRole"] = role
	}

	// What leads to it.
	for _, kind := range []string{"ca", "server", "replication"} {
		p.s.keep(core+"secrets/"+name+"-"+kind, object{"kind": "Secret", "apiVersion": "v1", "metadata": owned(object{}), "data": object{"ca.crt": base64.StdEncoding.EncodeToString([]byte(p.s.CA()))}})
	}
	services := append([]any{object{"serviceTemplate": object{"metadata": object{"name": name + "-rw"}}}}, items(o, "spec", "managed", "services", "additional")...)
	var kept []string
	for _, one := range services {
		meta := owned(object{})
		if labels, _ := at(one, "serviceTemplate", "metadata", "labels").(object); labels != nil {
			maps.Copy(meta["labels"].(object), labels)
		}
		if notes := at(one, "serviceTemplate", "metadata", "annotations"); notes != nil {
			meta["annotations"] = notes
		}
		spec := object{"selector": object{member: name, "cnpg.io/instanceRole": "primary"}, "ports": []any{object{"name": "postgres", "port": 5432, "targetPort": 5432, "protocol": "TCP"}}}
		if given, _ := at(one, "serviceTemplate", "spec").(object); given != nil {
			maps.Copy(spec, given)
		}
		at := core + "services/" + text(one, "serviceTemplate", "metadata", "name")
		made := object{"kind": "Service", "apiVersion": "v1", "metadata": meta, "spec": spec}
		if old := p.s.objects[at]["status"]; old != nil {
			made["status"] = old
		}
		p.s.keep(at, made)
		kept = append(kept, at)
	}
	for _, s := range p.paths(core+"services/", "") {
		if text(p.s.objects[s], "metadata", "labels", member) == name && !slices.Contains(kept, s) {
			delete(p.s.objects, s)
		}
	}

	archiving := object{"type": "ContinuousArchiving", "status": "True", "reason": "ContinuousArchivingSuccess", "message": "Continuous archiving is working"}
	if p.broken != "" {
		archiving = object{"type": "ContinuousArchiving", "status": "False", "reason": "ContinuousArchivingFailing", "message": p.broken}
	} else if plugin != nil {
		p.bucket.Put(prefix+"/wals/0000000100000000/000000010000000000000001", "log")
	}
	waits(Healthy, "")
	healthy := "True"
	if len(ready) < int(want) {
		waits("Waiting for the instances to become active", "Some instances are not yet active. Please wait.")
		healthy = "False"
	}
	maps.Copy(status, object{"instances": len(names), "readyInstances": len(ready), "instanceNames": names, "currentPrimary": d.primary, "targetPrimary": d.primary, "image": at(o, "spec", "imageName"), "writeService": name + "-rw",
		"conditions": []any{object{"type": "Ready", "status": healthy}, archiving}})
}

// instances puts each instance on a node of its own, and returns those that serve.
func (p *Postgres) instances(core string, claims []string, o object, owned func(object) object) (names, ready []string) {
	var nodes []string
	for _, n := range p.paths("/api/v1/nodes/", "") {
		nodes = append(nodes, strings.TrimPrefix(n, "/api/v1/nodes/"))
	}
	used := map[string]bool{}
	for _, c := range claims {
		used[text(p.s.objects[core+"pods/"+c[strings.LastIndex(c, "/")+1:]], "spec", "nodeName")] = true
	}
	for _, c := range claims {
		instance := c[strings.LastIndex(c, "/")+1:]
		names = append(names, instance)
		node := text(p.s.objects[core+"pods/"+instance], "spec", "nodeName")
		if i := slices.IndexFunc(nodes, func(n string) bool { return !used[n] && !p.lost[n] }); node == "" && i >= 0 {
			node = nodes[i]
			used[node] = true
		}
		spec := object{"containers": []any{object{"name": "postgres", "image": at(o, "spec", "imageName"), "resources": at(o, "spec", "resources")}}, "volumes": []any{object{"name": "pgdata", "persistentVolumeClaim": object{"claimName": instance}}}}
		phase, serves := "Pending", "False"
		if node != "" {
			spec["nodeName"], phase = node, "Running"
			if !p.lost[node] {
				serves = "True"
				ready = append(ready, instance)
			}
		}
		p.s.keep(core+"pods/"+instance, object{"kind": "Pod", "apiVersion": "v1", "metadata": owned(object{"cnpg.io/instanceName": instance, "cnpg.io/podRole": "instance"}), "spec": spec,
			"status": object{"phase": phase, "conditions": []any{object{"type": "Ready", "status": serves}}}})
	}
	return names, ready
}

// schedule takes the first backup of a schedule that asks for it at once.
func (p *Postgres) schedule(path string, o object) {
	if at(o, "spec", "immediate") != true || at(o, "status", "lastScheduleTime") != nil {
		return
	}
	space, name := split(path)
	now := time.Now().UTC()
	o["status"] = object{"lastScheduleTime": now.Format(time.RFC3339), "nextScheduleTime": now.AddDate(0, 0, 1).Format(time.RFC3339)}
	meta := object{"labels": object{member: text(o, "spec", "cluster", "name"), "cnpg.io/scheduled-backup": name}}
	switch text(o, "spec", "backupOwnerReference") {
	case "self":
		meta["ownerReferences"] = []any{object{"kind": "ScheduledBackup", "name": name, "uid": text(o, "metadata", "uid")}}
	case "cluster":
		of := text(o, "spec", "cluster", "name")
		meta["ownerReferences"] = []any{object{"kind": "Cluster", "name": of, "uid": text(p.s.objects[cnpg+space+"/clusters/"+of], "metadata", "uid")}}
	}
	p.s.keep(cnpg+space+"/backups/"+name+"-"+now.Format("20060102150405"), object{"kind": "Backup", "apiVersion": "postgresql.cnpg.io/v1", "metadata": meta,
		"spec": object{"cluster": at(o, "spec", "cluster"), "method": at(o, "spec", "method"), "pluginConfiguration": at(o, "spec", "pluginConfiguration")}})
}

// backup takes a backup once. One of a database that is not there yet waits.
func (p *Postgres) backup(path string, o object) {
	if phase := text(o, "status", "phase"); phase != "" && phase != "pending" {
		return
	}
	space, _ := split(path)
	name := text(o, "spec", "cluster", "name")
	of := p.s.objects[cnpg+space+"/clusters/"+name]
	if ready, _ := at(of, "status", "readyInstances").(int); ready == 0 {
		o["status"] = object{"phase": "pending"}
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	status := object{"method": "plugin", "startedAt": now, "stoppedAt": now, "phase": "completed"}
	o["status"] = status
	var plugin any
	if all := items(of, "spec", "plugins"); len(all) > 0 {
		plugin = all[0]
	}
	prefix, problem := p.store(space, name, plugin)
	if text(o, "spec", "method") != "plugin" {
		problem = "no barmanObjectStore section defined on the target cluster"
	}
	if p.broken != "" {
		problem = p.broken
	}
	last := "lastSuccessfulBackupTime"
	if problem != "" {
		delete(status, "stoppedAt")
		status["phase"], status["error"], last = "failed", problem, "lastFailedBackupTime"
	} else {
		id := fmt.Sprintf("%sT%06d", time.Now().UTC().Format("20060102"), len(p.bucket.Keys()))
		status["backupId"] = id
		p.bucket.Put(prefix+"/base/"+id+"/backup.info", "status=DONE")
		p.bucket.Put(prefix+"/base/"+id+"/data.tar", "data")
	}
	store := p.s.objects[barman+space+"/objectstores/"+text(plugin, "parameters", "barmanObjectName")]
	if store == nil {
		return
	}
	window, _ := at(store, "status", "serverRecoveryWindow").(object)
	if window == nil {
		window = object{}
	}
	server := prefix[strings.LastIndex(prefix, "/")+1:]
	entry, _ := window[server].(object)
	if entry == nil {
		entry = object{}
	}
	if entry[last] = now; problem == "" && entry["firstRecoverabilityPoint"] == nil {
		entry["firstRecoverabilityPoint"] = now
	}
	window[server] = entry
	store["status"] = object{"serverRecoveryWindow": window}
}

// invalid is the answer of a webhook that refuses.
func invalid(why string) (int, object) {
	return http.StatusUnprocessableEntity, object{"kind": "Status", "reason": "Invalid", "message": "admission webhook denied the request: " + why}
}
