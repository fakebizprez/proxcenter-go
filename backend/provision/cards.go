package provision

import (
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
)

var (
	netKey     = regexp.MustCompile(`^net[0-9]+$`)
	digits     = regexp.MustCompile(`^[0-9]+$`)
	vlanItem   = regexp.MustCompile(`^([0-9]+)(?:-([0-9]+))?$`)
	bridgeName = regexp.MustCompile(`bridge=([^,]+)`)
	cardModels = []string{"e1000", "e1000-82540em", "e1000-82544gc", "e1000-82545em", "e1000e", "i82551", "i82557b", "i82559er", "ne2k_isa", "ne2k_pci", "pcnet", "rtl8139", "virtio", "vmxnet3"}
)

func bridgeOf(line string) string {
	if m := bridgeName.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	return ""
}

// listed reads a comma separated list of configuration keys.
func listed(v any) (keys []string) {
	list, _ := v.(string)
	for key := range strings.SplitSeq(list, ",") {
		if key = strings.TrimSpace(key); key != "" {
			keys = append(keys, key)
		}
	}
	return keys
}

func isCard(key string) bool { return netKey.MatchString(key) }

func badCard(message string) error { return api.Refuse(http.StatusBadRequest, message) }

// cardOptions reads a network card so that two spellings of one card are equal.
func cardOptions(line string) (map[string]string, error) {
	out := map[string]string{}
	bare := strings.NewReplacer(":", "", "-", "")
	for part := range strings.SplitSeq(line, ",") {
		if part == "" {
			continue
		}
		key, value, _ := strings.Cut(part, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		add := map[string]string{key: value}
		switch {
		case slices.Contains(cardModels, key):
			add = map[string]string{"model": key}
			if value != "" {
				add["mac"] = strings.ToUpper(bare.Replace(value))
			}
		case key == "macaddr" || key == "hwaddr":
			add = map[string]string{"mac": strings.ToUpper(bare.Replace(value))}
		case key == "tag" && value != "":
			n, err := strconv.Atoi(value)
			if !digits.MatchString(value) || err != nil || n < 1 || n > 4094 {
				return nil, badCard("Invalid NIC VLAN tag")
			}
			add[key] = strconv.Itoa(n)
		case key == "trunks":
			list, err := trunks(value)
			if err != nil {
				return nil, err
			}
			add[key] = list
		}
		for key, value := range add {
			if _, twice := out[key]; twice {
				return nil, badCard("Duplicate NIC property: " + key)
			}
			out[key] = value
		}
	}
	return out, nil
}

// trunks writes a list of VLANs in one way: "3;1-2" is "1;2;3".
func trunks(list string) (string, error) {
	var has [4095]bool
	for item := range strings.SplitSeq(list, ";") {
		if item == "" {
			continue
		}
		m := vlanItem.FindStringSubmatch(item)
		if m == nil {
			return "", badCard("Invalid NIC VLAN trunks")
		}
		from, err := strconv.Atoi(m[1])
		to := from
		if m[2] != "" && err == nil {
			to, err = strconv.Atoi(m[2])
		}
		if err != nil || from < 1 || to > 4094 || to < from {
			return "", badCard("Invalid NIC VLAN trunks")
		}
		for id := from; id <= to; id++ {
			has[id] = true
		}
	}
	var out []string
	for id, yes := range has {
		if yes {
			out = append(out, strconv.Itoa(id))
		}
	}
	return strings.Join(out, ";"), nil
}

func revertsCard(body loose.Object) bool { return slices.ContainsFunc(listed(body["revert"]), isCard) }

func changesCard(body loose.Object) bool {
	return slices.ContainsFunc(pveform.Keys(body), isCard) || revertsCard(body) || slices.ContainsFunc(listed(body["delete"]), isCard)
}

// CardRights returns the rights that a tenant needs besides the usual ones to
// change the address or the VLANs of a network card. now is the configuration
// to change, and running the one the guest runs with, for a revert.
func CardRights(body loose.Object, now, running map[string]any) (rights []string, err error) {
	compare := func(key string, next any) error {
		before, err := cardOptions(text(now[key]))
		if err != nil {
			return err
		}
		after, err := cardOptions(text(next))
		if err != nil {
			return err
		}
		if before["mac"] != after["mac"] {
			rights = append(rights, "vm.config.nic.mac")
		}
		if before["tag"] != after["tag"] || before["trunks"] != after["trunks"] {
			rights = append(rights, "vm.config.nic.vlan")
		}
		return nil
	}
	for _, key := range pveform.Keys(body) {
		if isCard(key) {
			if err := compare(key, body[key]); err != nil {
				return nil, err
			}
		}
	}
	for _, key := range listed(body["revert"]) {
		if !isCard(key) {
			continue
		}
		if running == nil {
			return nil, badCard("Current NIC configuration is required to revert pending changes")
		}
		if err := compare(key, running[key]); err != nil {
			return nil, err
		}
	}
	slices.Sort(rights)
	return slices.Compact(rights), nil
}

// linkOnly reports whether a change of a card only plugs it in or out.
func linkOnly(before, after string) (bool, error) {
	if before == "" || after == "" {
		return false, nil
	}
	old, err := cardOptions(before)
	if err != nil {
		return false, err
	}
	new, err := cardOptions(after)
	if err != nil {
		return false, err
	}
	was, plugged := old["link_down"]
	is, plug := new["link_down"]
	delete(old, "link_down")
	delete(new, "link_down")
	same := len(old) == len(new)
	for key, v := range old {
		if other, ok := new[key]; !ok || other != v {
			same = false
		}
	}
	return same && (was != is || plugged != plug), nil
}

func filtered(line string) bool {
	return slices.ContainsFunc(strings.Split(line, ","), func(part string) bool { return strings.TrimSpace(part) == "firewall=1" })
}

// Filtered returns a network card with its firewall on or off.
func Filtered(line string, on bool) string {
	var out []string
	placed := false
	for part := range strings.SplitSeq(line, ",") {
		switch {
		case part == "":
		case !strings.HasPrefix(strings.TrimSpace(part), "firewall="):
			out = append(out, part)
		default:
			if on && !placed {
				out = append(out, "firewall=1")
			}
			placed = true
		}
	}
	if on && !placed {
		out = append(out, "firewall=1")
	}
	return strings.Join(out, ",")
}

// startsFiltered says whether the provider wants the firewall of a card on. A
// new one starts with it.
func startsFiltered(now map[string]any, key string) bool {
	return now[key] == nil || filtered(text(now[key]))
}

// keepFirewall keeps the firewall of the cards of a guest as it is: only the
// provider turns it on and off.
func keepFirewall(body loose.Object, now, running map[string]any) error {
	for key, v := range body {
		if isCard(key) {
			body[key] = Filtered(text(v), startsFiltered(now, key))
		}
	}
	for _, key := range listed(body["revert"]) {
		if isCard(key) && (running == nil || filtered(text(running[key])) != filtered(text(now[key]))) {
			return forbidden("The firewall of a network interface is managed by your provider")
		}
	}
	return nil
}

// checkNetworks holds the network cards of a request to the networks of the
// tenant's virtual datacenter.
func checkNetworks(c *api.Call, connection string, cards map[string]any) error {
	may, err := guests.AllowedNetworks(c, c.Caller.Tenant, connection)
	if err != nil {
		return err
	}
	for _, key := range pveform.Keys(cards) {
		if !isCard(key) {
			continue
		}
		if problem := may.Check(text(cards[key])); problem != "" {
			return forbidden(problem)
		}
	}
	return nil
}
