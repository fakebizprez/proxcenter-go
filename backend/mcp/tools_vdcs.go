package mcp

func init() {
	aVDC := arg{name: "vdc", at: "id", about: "The id of the virtual datacenter, from list_vdcs."}
	aNetwork := arg{name: "network", at: "vnet", about: "The id of the network, from list_vdc_networks."}
	add(
		tool{name: "list_vdcs", entry: "vdcs-list", foreign: true, list: "data",
			about: "List the virtual datacenters this token can see, with their connection, nodes, storages, limits and what they use."},
		tool{name: "list_vdc_networks", entry: "vdc-vnets-list", foreign: true, list: "data", args: []arg{aVDC},
			about: "List the networks of a virtual datacenter with their subnets."},
		tool{name: "list_network_addresses", entry: "vdc-vnet-ipam", foreign: true, list: "data.allocations", args: []arg{aVDC, aNetwork},
			about: "List the addresses of a network that are taken, and by which guest."},

		tool{name: "create_vdc_network", entry: "vdc-vnet-create", new: true, noKey: "its name refuses a second one", harmless: "a new network has nobody on it",
			about: "Make a network in a virtual datacenter.",
			args: []arg{aVDC,
				{name: "name", at: "displayName", about: "A name of up to 20 small letters, digits and dashes that starts with a letter."},
				{name: "description", optional: true, about: "What it is for."},
				{name: "subnet", is: object, optional: true, about: "Its addresses, when ProxCenter should hand them out.", of: []arg{
					{name: "cidr", about: "The addresses, such as 10.42.0.0/24."},
					{name: "gateway", about: "The address of the gateway, such as 10.42.0.1."},
					{name: "dnsServers", is: texts, optional: true, about: "The name servers for its guests."},
				}}}},
		tool{name: "delete_vdc_network", entry: "vdc-vnet-delete", args: []arg{aVDC, aNetwork},
			about: "Delete a network of a virtual datacenter. It is refused while a guest has a card on it.",
			asks: &asks{look: "vdc-vnet-get", same: []string{"data.id", "data.vdcId", "data.pveName", "data.displayName"},
				says: `Delete the network "{data.displayName}" ({data.pveName}).`}},
	)
	without("not there yet: a network that exists is changed in the app", "vdc-vnet-update", "vdc-evpn-network-update")
	without("list_vdc_networks and list_network_addresses show it", "vdc-vnet-get", "vdc-vnet-ipam-next-free", "vdc-evpn-networks")
	without("moves between virtual datacenters belong to the provider", "vdc-moves-list", "vdc-move-get")
	without("it changes what tenants get, or shows it to the provider only", "admin-vdcs-list", "admin-vdc-get", "admin-vdc-create", "admin-vdc-update", "admin-vdc-delete",
		"vdc-gpu-quota-get", "vdc-gpu-quota-update", "storage-policies-list", "storage-policy-create", "storage-policy-update", "storage-policy-delete",
		"evpn-zones-list", "evpn-zone-get", "evpn-zone-create", "evpn-zone-update", "evpn-zone-delete", "evpn-zone-member-add", "evpn-zone-member-remove")
}
