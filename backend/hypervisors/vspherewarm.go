package hypervisors

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// What a copy of a VMware machine that runs needs besides: room on its
// datastores, the adapter of its host that the data goes through, and the
// network settings of its guest.

// Store is a datastore with its room in bytes.
type Store struct {
	Name           string // as vSphere writes it
	Capacity, Free int64
}

var storeID = pattern(`^[A-Za-z0-9_:-]+$`)

// Room reads the free space of some datastores.
func (v *VSphere) Room(ctx context.Context, ids []string) ([]Store, error) {
	ids = slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return !storeID.MatchString(id) })
	if len(ids) == 0 {
		return nil, nil
	}
	text, err := v.call(ctx, soapTimeout, v.read("Datastore", []string{"summary.name", "summary.capacity", "summary.freeSpace"}, ids...))
	if err != nil {
		return nil, err
	}
	var out []Store
	for _, part := range objects(text) {
		capacity, bad := strconv.ParseInt(strings.TrimSpace(prop(part, "summary.capacity")), 10, 64)
		free, odd := strconv.ParseInt(strings.TrimSpace(prop(part, "summary.freeSpace")), 10, 64)
		if id := first(`<obj type="Datastore">([^<]+)</obj>`, part); id != "" && bad == nil && odd == nil {
			out = append(out, Store{either(prop(part, "summary.name"), id), capacity, free})
		}
	}
	return out, nil
}

const (
	nfcService        = "vSphereBackupNFC"
	managementService = "management"
)

// CopyThrough has a vCenter send disk data through one adapter of a host, and
// returns what it changed there. The setting stays.
func (v *VSphere) CopyThrough(ctx context.Context, at CopyInterfaces, device string) (changes []string, err error) {
	i := slices.IndexFunc(at.Adapters, func(a VMK) bool { return a.Device == device })
	if i < 0 {
		return nil, failed("VMkernel adapter %s does not exist on %s", device, at.Host)
	}
	if slices.Contains(at.Adapters[i].Services, nfcService) {
		return nil, nil
	}
	change := func(method, device string) error {
		if !pattern(`^vmk\d{1,3}$`).MatchString(device) {
			return failed("Invalid VMkernel device %q", device)
		}
		if at.Manager == "" {
			return failed("The host did not expose its HostVirtualNicManager")
		}
		text, err := v.call(ctx, soapTimeout, fmt.Sprintf(`<urn:%[1]s><urn:_this type="HostVirtualNicManager">%[2]s</urn:_this><urn:nicType>%[3]s</urn:nicType><urn:device>%[4]s</urn:device></urn:%[1]s>`, method, escape(at.Manager), nfcService, device))
		if err != nil {
			return err
		}
		if why := describeFault(text); why != "" {
			return failed("%s (%s, %s) failed: %s", method, nfcService, device, why)
		}
		return nil
	}
	for _, a := range at.Adapters {
		if slices.Contains(a.Services, nfcService) {
			if err := change("DeselectVnicForNicType", a.Device); err != nil {
				return changes, err
			}
			changes = append(changes, "removed the "+nfcService+" tag from "+a.Device)
		}
	}
	// Without a tag the data goes through the management adapter anyway.
	if !slices.Contains(at.Adapters[i].Services, managementService) {
		if err := change("SelectVnicForNicType", device); err != nil {
			return changes, err
		}
		changes = append(changes, "tagged "+device+" "+nfcService)
	}
	return changes, nil
}

// StaticIP is an IPv4 address that someone set by hand in a guest.
type StaticIP struct {
	MAC, Address string
	Prefix       int
	Gateway      string // or ""
	DNS          []string
	More         int // other addresses of the same card
}

// StaticIPs reads what VMware Tools tell of the network of a guest. It is a
// help: without an answer there are none.
func (v *VSphere) StaticIPs(ctx context.Context, vm string) []StaticIP {
	text, err := v.all(ctx, v.read("VirtualMachine", []string{"guest.net", "guest.ipStack"}, vm))
	if err != nil {
		return nil
	}
	return staticIPs(text)
}

func isIPv4(s string) bool {
	parts := strings.Split(s, ".")
	return len(parts) == 4 && !slices.ContainsFunc(parts, func(p string) bool {
		n, err := strconv.Atoi(p)
		return err != nil || n > 255 || len(p) > 3 || !pattern(`^\d+$`).MatchString(p)
	})
}

func staticIPs(text string) []StaticIP {
	blocks := func(in, name string) []string {
		var out []string
		for _, m := range pattern(`<`+name+`(?:\s[^>]*)?>([\s\S]*?)</`+name+`>`).FindAllStringSubmatch(in, -1) {
			out = append(out, m[1])
		}
		return out
	}
	addresses := func(in []string) []string {
		var out []string
		if len(in) == 0 {
			return nil
		}
		for _, m := range pattern(`<ipAddress>([^<]*)</ipAddress>`).FindAllStringSubmatch(in[0], -1) {
			if isIPv4(m[1]) {
				out = append(out, m[1])
			}
		}
		return out
	}
	var routes, servers []string
	for _, stack := range blocks(prop(text, "guest.ipStack"), "GuestStackInfo") {
		routes = append(routes, blocks(stack, "ipRoute")...)
		servers = append(servers, addresses(blocks(stack, "dnsConfig"))...)
	}
	var out []StaticIP
	for i, card := range blocks(prop(text, "guest.net"), "GuestNicInfo") {
		ip := StaticIP{MAC: strings.ToLower(tag("macAddress", card)), DNS: addresses(blocks(card, "dnsConfig"))}
		config := append(blocks(card, "ipConfig"), "")[0]
		if !pattern(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`).MatchString(ip.MAC) || first(`<ipv4>\s*<enable>([^<]*)</enable>`, config) != "false" {
			continue
		}
		found := 0
		for _, m := range pattern(`<ipAddress>\s*<ipAddress>([^<]*)</ipAddress>\s*<prefixLength>(\d+)</prefixLength>\s*(?:<origin>([^<]*)</origin>)?`).FindAllStringSubmatch(config, -1) {
			prefix := int(number(m[2]))
			if !isIPv4(m[1]) || m[3] != "manual" || prefix < 1 || prefix > 32 {
				continue
			}
			if found++; found == 1 {
				ip.Address, ip.Prefix = m[1], prefix
			}
		}
		if found == 0 {
			continue
		}
		ip.More = found - 1
		for _, r := range routes {
			if to := addresses([]string{r}); ip.Gateway == "" && tag("network", r) == "0.0.0.0" && tag("prefixLength", r) == "0" && tag("device", r) == strconv.Itoa(i) && to != nil && to[0] == tag("ipAddress", r) {
				ip.Gateway = to[0]
			}
		}
		if ip.DNS == nil {
			ip.DNS = servers
		}
		out = append(out, ip)
	}
	return out
}
