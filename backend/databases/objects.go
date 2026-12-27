package databases

import (
	"encoding/base64"
	"hash/fnv"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sbricks"
	"github.com/fakebizprez/proxcenter-go/backend/k8sinfra"
	"github.com/fakebizprez/proxcenter-go/backend/k8stargets"
)

const (
	// label is on everything that belongs to a database, with its identifier. The
	// operator hands it on to the volumes.
	label = "proxcenter.io/database"

	cnpg         = "/apis/postgresql.cnpg.io/v1/namespaces"
	barman       = "/apis/barmancloud.cnpg.io/v1/namespaces"
	plugin       = "barman-cloud.cloudnative-pg.io"
	member       = "cnpg.io/cluster" // the operator's label on the pods of a database
	databasePort = 5432
	managerPort  = 8000 // where the operator talks to an instance
	hostLabel    = "kubernetes.io/hostname"

	// PostgreSQL recovers no backup with fewer connections than its source had, so this
	// is the same for every size.
	connections = "200"
)

// The backup plugin runs beside every instance. This is what it takes on top of the
// size that the tenant chose.
const (
	sidecarCPU      = 100 // thousandths of a processor
	sidecarMemory   = 256 // MiB
	sidecarMemoryUp = 1024
)

// thing is an object with its place in the cluster.
type thing struct {
	Path   string     `json:"path"`
	Object k8s.Object `json:"object"`
}

func newThing(base, plural, version, kind, namespace, name string, labels, rest k8s.Object) thing {
	all := k8s.Object{k8s.ManagedBy: "proxcenter"}
	for k, v := range labels {
		all[k] = v
	}
	o := k8s.Object{"apiVersion": version, "kind": kind, "metadata": k8s.Object{"name": name, "namespace": namespace, "labels": all}}
	for k, v := range rest {
		o[k] = v
	}
	return thing{k8s.Path(base, namespace, plural, name), o}
}

const (
	core     = "/api/v1/namespaces"
	networks = "/apis/networking.k8s.io/v1/namespaces"
)

// more returns the larger limits. A quota below what is there would keep a pod from
// coming back after its node was lost, so a grant that was lowered does not lower it.
func (g grant) more(used grant) grant {
	return grant{max(g.Databases, used.Databases), max(g.VCPUs, used.VCPUs), max(g.MemoryMB, used.MemoryMB), max(g.StorageGB, used.StorageGB)}
}

// keysThing is the Secret with the keys of the bucket, for all databases of a namespace.
func keysThing(namespace string, t *k8stargets.Target) thing {
	o := t.DatabaseKeys(namespace)
	return thing{k8s.Path(core, namespace, "secrets", k8s.Name(o)), o}
}

// spaceThings are the namespace of a virtual datacenter and what holds for all
// databases in it. room is the grant, or what is used already when that is more.
func spaceThings(namespace string, room grant) []thing {
	secured := k8s.Object{k8s.ManagedBy: "proxcenter"}
	for _, mode := range []string{"enforce", "audit", "warn"} {
		secured["pod-security.kubernetes.io/"+mode] = "restricted"
	}
	instances := 3 * room.Databases
	mib := func(n int) string { return strconv.Itoa(n) + "Mi" }
	return []thing{
		{k8s.Path(core, namespace), k8s.Object{"apiVersion": "v1", "kind": "Namespace", "metadata": k8s.Object{"name": namespace, "labels": secured}}},
		newThing(core, "resourcequotas", "v1", "ResourceQuota", namespace, "databases", nil, k8s.Object{"spec": k8s.Object{"hard": k8s.Object{
			"requests.cpu":           strconv.Itoa(room.VCPUs*1000+instances*sidecarCPU) + "m",
			"requests.memory":        mib(room.MemoryMB + instances*sidecarMemory),
			"requests.storage":       strconv.Itoa(room.StorageGB) + "Gi",
			"persistentvolumeclaims": strconv.Itoa(instances),
			"services.loadbalancers": strconv.Itoa(room.Databases),
			"services.nodeports":     "0",
		}}}),
		// A quota takes no pod that does not say what it needs.
		newThing(core, "limitranges", "v1", "LimitRange", namespace, "databases", nil, k8s.Object{"spec": k8s.Object{"limits": []any{
			k8s.Object{"type": "Container", "defaultRequest": k8s.Object{"cpu": "50m", "memory": mib(64)}}}}}),
		newThing(networks, "networkpolicies", "networking.k8s.io/v1", "NetworkPolicy", namespace, "closed", nil, k8s.Object{"spec": k8s.Object{"podSelector": k8s.Object{}, "policyTypes": []any{"Ingress", "Egress"}}}),
	}
}

// shape is all that the objects of a database are made from.
type shape struct {
	ID        string
	Namespace string
	Name      string // of the objects in the cluster
	Image     string
	Size      Size
	StorageGB int
	Class     string
	Instances int
	Spread    bool // the instances stand on different Proxmox nodes
	Pool      string
	Address   string         // once there is one, so that it stays
	From      []netip.Prefix // who may connect
	Days      int            // one can go back
	Server    string         // the address of the API server, as ProxCenter reaches it
	Source    string         // the object of the database whose backup it began with, or ""
	SourceAt  *time.Time     // up to when, or nil for the newest state
}

// folderOf is where the backups of a database are, below the folder of the bucket, by its
// name in the cluster.
func folderOf(object string) string { return "databases/" + object }

func (s shape) of(base, plural, version, kind, name string, rest k8s.Object) thing {
	return newThing(base, plural, version, kind, s.Namespace, name, k8s.Object{label: s.ID}, rest)
}

// login is the user of the database. The operator reads a new password only from a
// Secret with its label.
func (s shape) login(password string) thing {
	t := s.of(core, "secrets", "v1", "Secret", s.Name+"-login", k8s.Object{"type": "kubernetes.io/basic-auth",
		"data": k8s.Object{"username": base64.StdEncoding.EncodeToString([]byte(user)), "password": base64.StdEncoding.EncodeToString([]byte(password))}})
	k8s.Map(t.Object, "metadata", "labels")["cnpg.io/reload"] = "true"
	return t
}

func port(n int, protocol string) k8s.Object { return k8s.Object{"port": n, "protocol": protocol} }

// policy says who reaches the instances, and whom they reach. It is the second filter
// beside that of the Service.
func (s shape) policy(t *k8stargets.Target) thing {
	pods := k8s.Object{"matchLabels": k8s.Object{member: s.Name}}
	others := []any{k8s.Object{"podSelector": pods}}
	var clients []any
	for _, cidr := range filter(s.From) {
		clients = append(clients, k8s.Object{"ipBlock": k8s.Object{"cidr": cidr}})
	}
	operator := []any{k8s.Object{"namespaceSelector": k8s.Object{"matchLabels": k8s.Object{"kubernetes.io/metadata.name": k8sbricks.OperatorSpace}}, "podSelector": k8s.Object{"matchLabels": k8s.Object{"app.kubernetes.io/name": "cloudnative-pg"}}}}
	own := []any{port(databasePort, "TCP"), port(managerPort, "TCP")}
	// The API server is behind an address of the cluster, which some networks translate
	// before they look at a policy and some after. Its servers change, and a primary that
	// reaches neither one of them nor another instance is stopped. So this names ports and
	// no addresses.
	api := []any{port(443, "TCP"), port(6443, "TCP")}
	if u, err := url.Parse(s.Server); err == nil {
		if n, _ := strconv.Atoi(u.Port()); n > 0 && n != 443 && n != 6443 {
			api = append(api, port(n, "TCP"))
		}
	}
	host, number := t.Place()
	bucket := k8s.Object{"ports": []any{port(number, "TCP")}}
	if a, err := netip.ParseAddr(host); err == nil { // a policy knows no names
		bucket["to"] = []any{k8s.Object{"ipBlock": k8s.Object{"cidr": netip.PrefixFrom(a, a.BitLen()).String()}}}
	}
	return s.of(networks, "networkpolicies", "networking.k8s.io/v1", "NetworkPolicy", s.Name, k8s.Object{"spec": k8s.Object{
		"podSelector": pods, "policyTypes": []any{"Ingress", "Egress"},
		"ingress": []any{
			k8s.Object{"from": clients, "ports": []any{port(databasePort, "TCP")}},
			k8s.Object{"from": operator, "ports": own},
			k8s.Object{"from": others, "ports": own},
		},
		"egress": []any{
			k8s.Object{"ports": []any{port(53, "UDP"), port(53, "TCP")}},
			k8s.Object{"ports": api},
			k8s.Object{"to": others, "ports": own},
			bucket,
		},
	}})
}

// store is the folder of the database in the bucket.
func (s shape) store(t *k8stargets.Target) thing {
	o := s.folder(t, s.Name, s.Name)
	k8s.Map(o.Object, "spec")["retentionPolicy"] = strconv.Itoa(s.Days) + "d"
	return o
}

// origin is the folder of the database whose backup this one begins with. The plugin asks
// for it as long as the Cluster names it, also when its database is long gone. It says
// nothing about how long backups are kept, so that nothing is ever deleted there.
func (s shape) origin(t *k8stargets.Target) thing { return s.folder(t, s.Name+"-from", s.Source) }

func (s shape) folder(t *k8stargets.Target, name, of string) thing {
	return s.of(barman, "objectstores", "barmancloud.cnpg.io/v1", "ObjectStore", name, k8s.Object{"spec": k8s.Object{
		"configuration": t.DatabasePlace(folderOf(of)),
		"instanceSidecarConfiguration": k8s.Object{"resources": k8s.Object{
			"requests": k8s.Object{"cpu": strconv.Itoa(sidecarCPU) + "m", "memory": strconv.Itoa(sidecarMemory) + "Mi"},
			"limits":   k8s.Object{"memory": strconv.Itoa(sidecarMemoryUp) + "Mi"},
		}},
	}})
}

// cluster is the database itself. What decides on which node a pod may run is the same
// for one and for three instances, because a change of it restarts them.
func (s shape) cluster() thing {
	resources := k8s.Object{"cpu": strconv.Itoa(s.Size.VCPUs), "memory": strconv.Itoa(s.Size.MemoryMB) + "Mi"}
	postgres := k8s.Object{
		"parameters": k8s.Object{
			"max_connections": connections,
			"shared_buffers":  strconv.Itoa(s.Size.MemoryMB/4) + "MB",
			// Without it, an instance that is lost fills the disk of the primary.
			"max_slot_wal_keep_size": strconv.Itoa(s.StorageGB*1024/4) + "MB",
		},
		"pg_hba": []any{"hostnossl all all all reject"},
	}
	if s.Instances > 1 {
		postgres["synchronous"] = k8s.Object{"method": "any", "number": 1, "dataDurability": "preferred"}
	}
	notes := k8s.Object{"metallb.io/address-pool": s.Pool}
	if s.Address != "" {
		notes["metallb.io/loadBalancerIPs"] = s.Address
	}
	from := []any{}
	for _, cidr := range filter(s.From) {
		from = append(from, cidr)
	}
	spec := k8s.Object{
		"instances":             s.Instances,
		"imageName":             s.Image,
		"enableSuperuserAccess": false,
		"enablePDB":             s.Instances > 1, // one instance must not keep its node from being emptied
		"inheritedMetadata":     k8s.Object{"labels": k8s.Object{label: s.ID}},
		"resources":             k8s.Object{"requests": resources, "limits": k8s.Clone(resources)},
		"storage":               k8s.Object{"size": strconv.Itoa(s.StorageGB) + "Gi", "storageClass": s.Class},
		"affinity":              k8s.Object{"enablePodAntiAffinity": true, "podAntiAffinityType": "required", "topologyKey": hostLabel},
		"bootstrap":             k8s.Object{"initdb": k8s.Object{"database": user, "owner": user, "secret": k8s.Object{"name": s.Name + "-login"}, "dataChecksums": true}},
		"postgresql":            postgres,
		"plugins":               []any{k8s.Object{"name": plugin, "isWALArchiver": true, "parameters": k8s.Object{"barmanObjectName": s.Name}}},
		"managed": k8s.Object{"services": k8s.Object{
			"disabledDefaultServices": []any{"ro", "r"},
			"additional": []any{k8s.Object{"selectorType": "rw", "updateStrategy": "patch", "serviceTemplate": k8s.Object{
				"metadata": k8s.Object{"name": s.Name + "-lb", "labels": k8s.Object{k8s.ManagedBy: "proxcenter", label: s.ID}, "annotations": notes},
				// Only Local keeps the address of the client, which both filters look at. A
				// port on the nodes would lead around the filter.
				"spec": k8s.Object{"type": "LoadBalancer", "externalTrafficPolicy": "Local", "allocateLoadBalancerNodePorts": false, "loadBalancerSourceRanges": from},
			}}},
		}},
	}
	if s.Source != "" {
		recovery := k8s.Object{"source": s.Source, "database": user, "owner": user, "secret": k8s.Object{"name": s.Name + "-login"}}
		if s.SourceAt != nil {
			recovery["recoveryTarget"] = k8s.Object{"targetTime": s.SourceAt.UTC().Format("2006-01-02T15:04:05.000Z07:00")}
		}
		spec["bootstrap"] = k8s.Object{"recovery": recovery}
		spec["externalClusters"] = []any{k8s.Object{"name": s.Source, "plugin": k8s.Object{"name": plugin, "parameters": k8s.Object{"barmanObjectName": s.Name + "-from", "serverName": s.Source}}}}
	}
	if s.Spread {
		spec["topologySpreadConstraints"] = []any{k8s.Object{"maxSkew": 1, "topologyKey": k8sinfra.ZoneLabel, "whenUnsatisfiable": "DoNotSchedule", "labelSelector": k8s.Object{"matchLabels": k8s.Object{member: s.Name}}}}
	}
	return s.of(cnpg, "clusters", "postgresql.cnpg.io/v1", "Cluster", s.Name, k8s.Object{"spec": spec})
}

// schedule takes a backup at once, and one each night. Each database has a minute of
// its own between midnight and six in UTC, so that they do not all begin together.
func (s shape) schedule() thing {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s.Name))
	at := int(h.Sum32() % 360)
	return s.of(cnpg, "scheduledbackups", "postgresql.cnpg.io/v1", "ScheduledBackup", s.Name, k8s.Object{"spec": k8s.Object{
		"schedule": strings.Join([]string{"0", strconv.Itoa(at % 60), strconv.Itoa(at / 60), "*", "*", "*"}, " "), "immediate": true,
		"backupOwnerReference": "cluster", "cluster": k8s.Object{"name": s.Name}, "method": "plugin", "pluginConfiguration": k8s.Object{"name": plugin},
	}})
}

// things are the objects of a database but for its login, in the order in which they
// are made: what the operator needs comes before the Cluster.
func (s shape) things(t *k8stargets.Target) []thing {
	all := []thing{s.policy(t), s.store(t)}
	if s.Source != "" {
		all = append(all, s.origin(t))
	}
	return append(all, s.cluster(), s.schedule())
}
