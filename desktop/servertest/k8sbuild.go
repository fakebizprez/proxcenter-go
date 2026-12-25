package servertest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sbuild"
	internet "github.com/fakebizprez/proxcenter-go/backend/outside"
)

// Workshop is a server that can build clusters: with a stand-in for Proxmox, its
// machines, the cluster on them, and the places on the internet that it needs.
type Workshop struct {
	*httptest.Server
	Kit      *api.Kit
	PVE      *k8stest.PVE
	Machines *k8stest.Machines
	Kube     *k8stest.Server
	Hub      *k8stest.Hub
}

// RoundTrip answers for the internet.
func (w *Workshop) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == "update.k3s.io" || r.URL.Host == "github.com" {
		return k8stest.Releases{}.RoundTrip(r)
	}
	return w.Hub.RoundTrip(r)
}

// NewWorkshop starts one. Its Proxmox connection is called lab.
func NewWorkshop(t *testing.T) *Workshop {
	t.Helper()
	w := &Workshop{PVE: k8stest.NewPVE(t), Kube: k8stest.New(t), Hub: k8stest.NewHub(t)}
	w.Kube.Live()
	w.Machines = k8stest.NewMachines(w.PVE, w.Kube)
	t.Cleanup(w.Machines.Close)
	w.Server, w.Kit = startKit(t, func(k *api.Kit) {
		internet.Of(k).RoundTripper = w
		n := k8sbuild.NetworkOf(k)
		n.SSH, n.API, n.Pause = w.Machines.At, func(string) string { return w.Kube.URL }, 2*time.Millisecond
		n.Taken = func(_ context.Context, address string) bool { return w.Machines.MachineAt(address) }
	})
	w.PVE.Register(t, w.Kit, "lab")
	w.Machines.Nodes(t, w.Kit, "lab")
	return w
}
