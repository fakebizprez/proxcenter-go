package servertest

import (
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
)

// Serving is a server that knows a Kubernetes cluster which can serve databases: "one"
// with three nodes on three of Proxmox, the storage class "fast" and MetalLB, and the
// bucket "store". Nothing for databases is installed yet. The tenant "Acme" has the
// virtual datacenter "Shop".
type Serving struct {
	*httptest.Server
	DB   *pgxpool.Pool
	Kube *k8stest.Server
}

// StartServing starts one.
func StartServing(t *testing.T) *Serving {
	t.Helper()
	out, k := startKit(t, nil)
	v := &Serving{out, k.DB, k8stest.New(t)}
	bucket, pve := k8stest.NewPlainBucket(t), k8stest.NewPVE(t)
	v.Kube.Live()
	v.Kube.Postgres(bucket, "10.0.0.64", "10.0.0.65", "10.0.0.66", "10.0.0.67")
	v.Kube.Register(t, k, "one")
	pve.Register(t, k, "lab")
	pve.Storages[0]["shared"] = 1
	bucket.Register(t, k, "store")
	for i := range 3 {
		v.Kube.Put(t, fmt.Sprintf("/api/v1/nodes/n%d", i+1), fmt.Sprintf(`{"kind":"Node","apiVersion":"v1","metadata":{"labels":{"topology.kubernetes.io/zone":"pve%d"}},"spec":{},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.1%d"}],"conditions":[{"type":"Ready","status":"True"}]}}`, i+1, i+1))
	}
	v.Kube.Put(t, "/apis/storage.k8s.io/v1/storageclasses/fast", `{"kind":"StorageClass","apiVersion":"storage.k8s.io/v1","provisioner":"csi.proxmox.sinextra.dev","reclaimPolicy":"Delete","allowVolumeExpansion":true,"parameters":{"storage":"fast"}}`,
		"/apis/apiextensions.k8s.io/v1/customresourcedefinitions/ipaddresspools.metallb.io", `{"kind":"CustomResourceDefinition","apiVersion":"apiextensions.k8s.io/v1","spec":{"group":"metallb.io","names":{"plural":"ipaddresspools","kind":"IPAddressPool"},"versions":[{"name":"v1beta1","served":true}]}}`)
	apitest.Exec(t, k, `INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, updated_by, updated_at) VALUES ('m', 'default', 'one', 'metallb', 'installed', '{"range": "10.0.0.50-10.0.0.60"}', 'root', now())`,
		`INSERT INTO k8s_csi_identities (cluster_id, tenant_id, connection_id, pve_user, token_id, managed, storages, vmids, updated_at) VALUES ('one', 'default', 'lab', 'x@pve', 'x@pve!csi', true, '{fast}', '{}', now())`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, enabled, created_at, updated_at) VALUES ('shop', 'acme', 'lab', 'Shop', 'shop', 'pool-shop', true, now(), now())`)
	return v
}
