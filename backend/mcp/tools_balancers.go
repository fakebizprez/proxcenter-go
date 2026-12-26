package mcp

func init() {
	aBalancer := arg{name: "balancer", about: "The \"id\" of the load balancer, from list_balancers."}
	same := []string{"data.version", "data.name", "data.publicAddress.address"}
	// The names are those that get_balancer shows, so that a listener can be sent back.
	listeners := arg{name: "listeners", is: objects, of: []arg{
		{name: "id", optional: true, about: "The id of a listener that is there already, from get_balancer. Leave it out for a new one."},
		{name: "port", is: number, about: "The port that is open on the public address."},
		{name: "protocol", about: "tcp passes the bytes on, passthrough does so with TLS that ends at the target, http reads the requests, and https also ends TLS here.", only: []string{"tcp", "passthrough", "http", "https"}},
		{name: "sources", is: texts, about: "The networks that may come in, such as 198.51.100.0/24. 0.0.0.0/0 is everybody, so ask the person before you write that."},
		{name: "targets", is: objects, optional: true, about: "Where it goes: guests or addresses of the network. Without one nobody gets an answer.", of: []arg{
			{name: "id", optional: true, about: "The id of a target that is there already."},
			{name: "vmid", is: number, optional: true, about: "The number of a virtual machine of the same virtual datacenter, which is the last part of its id in list_guests."},
			{name: "address", optional: true, about: "An address in the network of the load balancer instead, such as that of a container."},
			{name: "port", is: number, about: "The port at the target."},
			{name: "weight", is: number, optional: true, about: "How much it gets beside the others, from 1 to 100. 1 when missing or 0. To give a target nothing, leave it out."},
		}},
		{name: "certificates", is: texts, optional: true, about: "For https: the ids of certificates. A person brings certificates, and get_balancer shows those in use."},
		{name: "redirect", is: yesNo, optional: true, about: "For http: send everybody to HTTPS. It then has no targets."},
		{name: "limit", is: number, optional: true, about: "How many connections it takes at once. That of the machine when missing."},
		{name: "idleSeconds", is: number, optional: true, about: "How long a connection may be silent, from 10 to 86400 seconds. 60 when missing."},
		{name: "method", optional: true, about: "How it shares the load. source keeps a client on its target. roundrobin when missing.", only: []string{"roundrobin", "leastconn", "source"}},
		{name: "proxyProtocol", is: yesNo, optional: true, about: "For tcp and passthrough: tell the target the address of the client in a PROXY header. The target must expect that."},
		{name: "check", is: object, optional: true, about: "How it finds out whether a target answers. A connection every 5 seconds when missing.", of: []arg{
			{name: "type", about: "tcp for a connection, http for a request.", only: []string{"tcp", "http"}},
			{name: "path", optional: true, about: "The path of the request, which must answer 200 to 399."},
			{name: "host", optional: true, about: "The host name in the request."},
			{name: "every", is: number, optional: true, about: "Seconds between two checks, from 2 to 60."},
			{name: "fall", is: number, optional: true, about: "Failures until a target counts as down."},
			{name: "rise", is: number, optional: true, about: "Answers until it counts as up again."},
		}},
	}}
	// The target is read together with what is wanted, and says in words what that opens and
	// closes, who the ids are, and what it costs.
	making, changing := listeners, listeners
	making.about = "The ports that it opens on its public address."
	changing.optional, changing.missing = true, "as it is"
	changing.about = "All its listeners from then on: one that is not in the list is closed. Take those of get_balancer with their ids, without the name, the state and the why of the targets, and change what should be different. They stay as they are when this is missing."

	add(
		tool{name: "list_balancers", entry: "vdc-balancers", foreign: true, list: "data.balancers", args: []arg{aVDC},
			about: "List the load balancers of a virtual datacenter with their public addresses, listeners and targets. Beside the list, \"networks\" says where a new one could stand, \"limit\" how many there may be, and \"why\" why none can be made."},
		tool{name: "get_balancer", entry: "vdc-balancer-get", foreign: true, args: []arg{aVDC, aBalancer},
			about: "Show a load balancer: its \"state\", what is wrong with it, and whether each target answers, as it was seen in the last minute. While \"work\" is running it is being made, changed or deleted, so ask again."},
		tool{name: "create_balancer", entry: "vdc-balancer-create", foreign: true, new: true,
			about: "Make a load balancer: a public address in front of guests of a virtual datacenter, on one or two machines of the provider. It costs from the moment it serves. The answer comes before it is done, so look with get_balancer. The firewall of each target must let in its two \"privateAddresses\".",
			args: []arg{aVDC,
				{name: "name", about: "Its name, which no other load balancer there has."},
				{name: "note", optional: true, missing: "none", about: "What it is for."},
				{name: "network", at: "networkId", about: "The \"id\" of a network, from the \"networks\" of list_balancers."},
				{name: "pool", at: "publicPool", optional: true, missing: "none", about: "The \"id\" of a pool that it gets a new public address from, from the \"pools\" of list_public_ips. Give either this or public_address."},
				{name: "public_address", at: "publicAddressId", optional: true, missing: "none", about: "The \"id\" of a public address that the virtual datacenter has already and that is on no guest."},
				{name: "machines", is: number, about: "2, so that it goes on when a host fails, or 1."},
				{name: "size", about: "The size of each machine: about 5000, 15000 or 40000 connections.", only: []string{"small", "medium", "large"}},
				making},
			asks: &asks{look: "vdc-balancers", with: []string{"name", "note", "network", "pool", "public_address", "machines", "size", "listeners"}, same: []string{"data.order"},
				says: `Make the load balancer "{args.name}" in the network {data.order.network|args.network}, machines: {args.machines}, size: {args.size}. Its public address: {data.order.publicAddress|args.pool|args.public_address}. What it opens there: {data.order.opens|args.listeners}. Note: {args.note}. ` +
					`What it costs, from the moment it serves until it is deleted: {data.order.costs|no price is shown here}.`}},
		tool{name: "change_balancer", entry: "vdc-balancer-update", foreign: true,
			about: "Change the name, the note or the listeners of a load balancer. What is missing stays as it is. It goes on after the answer, so look with get_balancer.",
			args: []arg{aVDC, aBalancer,
				{name: "name", optional: true, missing: "as it is", about: "Another name."},
				{name: "note", optional: true, missing: "as it is", about: "What it is for."},
				changing},
			asks: &asks{look: "vdc-balancer-get", with: []string{"listeners"}, same: append([]string{"data.change"}, same...), send: map[string]string{"version": "data.version"},
				says: `Change the load balancer "{data.name}" at {data.publicAddress.address}. Its name: {args.name}. Its note: {args.note}. What is open there now: {data.change.before|as it stays}. What is open from then on: {data.change.after|args.listeners}.`}},
		tool{name: "delete_balancer", entry: "vdc-balancer-delete", foreign: true, args: []arg{aVDC, aBalancer},
			about: "Delete a load balancer with its machines. Nobody reaches the guests through it any more. The guests stay as they are. It goes on after the answer: get_balancer answers 404 once it is gone.",
			asks: &asks{look: "vdc-balancer-get", same: same, send: map[string]string{"name": "data.name"},
				says: `Delete the load balancer "{data.name}" at {data.publicAddress.address}. Nobody reaches the guests behind it there any more. Its public address goes back, unless the virtual datacenter had it before.`}},
	)
	without("get_balancer shows what was seen in the last minute", "vdc-balancer-health")
	without("a person looks at work that stopped", "vdc-balancer-continue")
	without("it breaks open connections, and a person says when", "vdc-balancer-renew")
	without("a certificate comes with its private key, and a person or a program brings that", "vdc-balancer-certificates", "vdc-balancer-certificate-create", "vdc-balancer-certificate-update", "vdc-balancer-certificate-delete")
}
