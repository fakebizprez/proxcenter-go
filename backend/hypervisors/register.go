package hypervisors

import "github.com/fakebizprez/proxcenter-go/backend/api"

// Register adds the routes.
func Register(k *api.Kit) {
	get := func(path string, do func(*api.Call) error) {
		k.Path("/api/v1/"+path, map[string]api.Route{"GET": {Do: do}})
	}
	get("vmware/{id}/status", vmwareStatus)
	get("vmware/{id}/vms", vmwareList)
	get("vmware/{id}/vms/{vmid}", vmwareMachine)
	get("vmware/{id}/vms/{vmid}/copy-interfaces", vmwareCopyInterfaces)
	k.Path("/api/v1/vmware/{id}/vms/networks", map[string]api.Route{"POST": {Do: vmwareNetworks, NoAudit: "reads the networks of the listed machines and changes nothing"}})
	get("hyperv/{id}/status", hypervStatus)
	get("hyperv/{id}/vms", hypervList)
	get("hyperv/{id}/vms/{vmid}", hypervMachine)
	get("nutanix/{id}/status", nutanixStatus)
	get("nutanix/{id}/vms", nutanixList)
	get("nutanix/{id}/vms/{vmid}", nutanixMachine)
	get("xcpng/{id}/status", xenStatus)
	get("xcpng/{id}/vms", xenList)
	get("xcpng/{id}/vms/{vmid}", xenMachine)
}
