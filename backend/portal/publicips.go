package portal

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// The public addresses of a virtual datacenter, see docs/public-addresses.md. An address
// is taken, put on a machine and opened in steps of their own, so that nobody opens
// anything by putting it somewhere. The steps are in publicips_steps.go.

const (
	ipsRoute = "/api/v1/vdcs/{id}/public-ips"
	ipRoute  = ipsRoute + "/{ipId}"

	changeIPs   = "publicip.manage"
	changeCards = "vm.config.nic" // on the machine, for putting an address on it and taking it off
)

var toPublicIPs = ui.Link{Word: "Public addresses", To: address("public-ips")}

func init() {
	const all, one, machines, at = "GET " + ipsRoute, "GET " + ipRoute, "GET /api/v1/vms", "{vdc}/{ip}"
	// A page about a machine finds it as that of the machine itself does.
	theMachine := []string{all, one, machines, "GET " + guestRoute + "/config", "GET " + guestRoute + "/status"}
	add(area{path: "public-ips", title: toPublicIPs.Word, menu: network, order: 30, needs: "publicip.view", when: (*visit).offersPublicIPs,
		pages: []page{
			{show: publicIPs, asks: []string{all, machines}},
			{at: "{vdc}/new", show: askPublicIP, send: takePublicIP, asks: []string{all, "POST " + ipsRoute}},
			{at: "{vdc}/for/{kind}/{number}", show: askIPFor, send: chooseIPFor, asks: theMachine},
			{at: at, show: onePublicIP, asks: []string{one, machines, "GET " + reverseRoute}},
			{at: at + "/again", send: takeAgain, asks: []string{one, "POST " + ipsRoute}},
			{at: at + "/note", show: askIPNote, send: changeIPNote, asks: []string{one, "PUT " + ipRoute}},
			{at: at + "/open", show: askOpenings, send: changeOpenings, asks: []string{one, machines, "PUT " + ipRoute}},
			{at: at + "/machine", show: askMachineFor, send: chooseMachineFor, asks: []string{all, one, machines}},
			{at: at + "/machine/{kind}/{number}", show: askPutOn, send: putOn, asks: append([]string{"GET " + ipRoute + "/plan", "POST " + ipRoute + "/attach"}, theMachine...)},
			{at: at + "/off", show: askTakeOff, send: takeOff, asks: []string{one, machines, "POST " + ipRoute + "/detach"}},
			{at: at + "/give-back", show: askGiveBack, send: giveBack, asks: []string{one, machines, "DELETE " + ipRoute}},
		},
		words: map[string]words{
			"PUBLIC_IP_LIMIT":      {sure: true},
			"PUBLIC_IP_NONE_LEFT":  {say: "There is no address to take right now.", do: "Ask the provider.", sure: true},
			"PUBLIC_IP_NOT_FREE":   {say: "This address is not available.", do: "Take another one, or leave this empty.", sure: true, field: "address"},
			"PUBLIC_IP_PAUSED":     {say: "No public address can be taken or put on a machine at the moment.", do: "Ask the provider.", sure: true, kind: asPaused},
			"PUBLIC_IP_ON_GUEST":   {sure: true, kind: asPage},
			"PUBLIC_IP_OWNED":      {say: "A load balancer uses this address.", do: "Change it there.", sure: true, kind: asPage},
			"PUBLIC_IP_RESTS":      {say: "This address was given back.", do: "Take it again first.", sure: true, kind: asPage},
			"PUBLIC_IP_BUSY":       {say: "Something is being done with this address right now.", do: "Wait until that has ended, then try again.", sure: true},
			"PUBLIC_IP_GUEST":      {sure: true, kind: asPage},
			"PUBLIC_IP_NODE":       {say: "Where this machine runs now, there are no public addresses.", do: "Ask the provider to move it.", sure: true, kind: asPage},
			"PUBLIC_IP_ELSEWHERE":  {say: "Something else in the network uses this address.", do: "Ask the provider, or put another address on the machine.", sure: true, kind: asPage},
			"PUBLIC_IP_GUEST_LEFT": {say: "The machine is not in this virtual datacenter any more.", do: "Ask the provider to take the address off.", sure: true, kind: asPage},
			"PUBLIC_IP_RULES":      {say: "This is written down, but the firewall of the machine does not have it all yet.", do: "Send it once more."},
			"CLUSTER_FIREWALL_OFF": {say: "The firewall of the whole cluster is off, so nothing would protect the machine.", do: "Only the provider can switch it on.", sure: true, kind: asPage},
			"LIST_IN_THE_WAY":      {say: "Somebody made a list for a card of this machine by hand.", do: "Only the provider can take it away.", sure: true, kind: asPage},
			"LOOK_FIRST":           {say: "Something has changed since you looked.", do: "This is what happens now.", sure: true},
			"IN_USE":               {sure: true},
		},
		machine:  ipOfMachine,
		overview: ipsInTrouble,
	})
}

// aboutPublicIPs are the sentences of a refusal with the code PUBLIC_ADDRESS. The routes
// for snapshots, backups, cards and starts have them, so any page can meet one.
var aboutPublicIPs = []reading{
	{regexp.MustCompile(`^(\S+) belongs to (.+) of this guest, so it cannot change`), nil, "$1 belongs to $2 of this machine, so it stays as it is.", "Take the address off first."},
	{regexp.MustCompile(`^This guest has (.+) and can have one way out`), nil, "This machine has $1, and can have one way out only.", "Take the address off first."},
	{regexp.MustCompile(`^Rollback refused: the snapshot has (.+), and the guest does not have that now`), nil, "This snapshot has $1, and the machine does not have that now.",
		"If the address is still yours, put it on this machine first. Otherwise somebody else may have it, and this snapshot cannot come back."},
	{regexp.MustCompile(`^Rollback refused: in the snapshot nothing holds`), nil, "In this snapshot nothing holds the machine to its public address.", "Choose another snapshot."},
	{regexp.MustCompile(`^Work on (.+) of this guest goes on`), nil, "Somebody still puts $1 on this machine or takes it off.", "Wait until that has ended. If it stopped halfway, the page of the address says how to go on."},
	{regexp.MustCompile(`^This guest has (.+), and did not get that here`), nil, "This machine has $1, and did not get that here.", "It may belong to somebody else. Remove that card under “Networks”, then start the machine."},
	{regexp.MustCompile(`^The backup has (.+), which the guest does not have now`), nil, "The backup has $1, which the machine does not have now.", "Restore it without starting it."},
}

// publicIP is a public address of the open virtual datacenter.
type publicIP struct {
	ID, Address, Pool, PoolName, Note, State string

	Guest *string // the name of the machine
	On    *struct {
		Type, Card string
		VMID       int
	}
	Holder   *string // the load balancer that has it
	Way      *string // public or own, see waysOut
	Open     []opening
	AlsoOpen []string
	Effects  []string
	Problems []string
	ByHand   *struct {
		Address string
		Prefix  int
		Gateway string
		DNS     []string
		MAC     string
		Lines   []string
	}
	Rests *time.Time `json:"restsUntil"` // it was given back

	silent bool // the cluster did not answer, so this is what was seen last
	left   bool // the machine is not in the virtual datacenter any more
	gone   bool // the machine is in no list
}

// opening is what comes in by an address.
type opening struct {
	Proto string `json:"proto"`
	Ports string `json:"ports"`
	From  string `json:"from"`
	Note  string `json:"note"`
}

// ipPool is where addresses come from.
type ipPool struct {
	ID, Name   string
	Free       bool
	Most, Used int
}

func (p ipPool) hasRoom() bool { return p.Free && p.Used < p.Most }

// ipNote is what somebody should know about a copy or a restored machine.
type ipNote struct {
	Type, Name, About, Message string
	VMID                       int
}

type allIPs struct {
	Pools     []ipPool
	Addresses []publicIP
	Notes     []ipNote
}

// sharedIPs are the addresses that several parts of one page need.
type sharedIPs struct {
	once sync.Once
	all  allIPs
	no   *problem
}

// offersPublicIPs reports whether the provider has opened public addresses here.
func (v *visit) offersPublicIPs() bool { return slices.Contains(v.vdc.Offers, "public-ips") }

func (v *visit) publicIPs() (allIPs, *problem) {
	v.ips.once.Do(func() {
		answer, no := ask[data[allIPs]](v, get("/api/v1/vdcs/", v.vdc.ID, "/public-ips"))
		v.ips.all, v.ips.no = answer.Data, no
		for i := range v.ips.all.Addresses {
			v.ips.all.Addresses[i].tidy()
		}
	})
	return v.ips.all, v.ips.no
}

// publicIP returns the address that a page is about.
func (v *visit) publicIP() (publicIP, *problem) {
	answer, no := ask[data[publicIP]](v, get("/api/v1/vdcs/", v.vdc.ID, "/public-ips/", v.param("ip")))
	if no != nil && no.kind == asPage && no.link.To == "" {
		no.link = toPublicIPs
	}
	answer.Data.tidy()
	return answer.Data, no
}

var aGuest = regexp.MustCompile(`(^|[ (“])(G|g)uest([ .,;:)]|$)`)

// asMachines calls a guest what the portal calls it. A machine with that in its name keeps it.
func asMachines(text string) string {
	return aGuest.ReplaceAllStringFunc(text, func(word string) string {
		return strings.NewReplacer("guest", "machine", "Guest", "Machine").Replace(word)
	})
}

// tidy takes apart what the route says in sentences.
func (a *publicIP) tidy() {
	a.Problems = slices.DeleteFunc(a.Problems, func(text string) bool {
		old := strings.HasPrefix(text, "The cluster does not answer")
		a.silent = a.silent || old
		a.left = a.left || strings.HasPrefix(text, "The guest is not in this virtual datacenter any more")
		return old
	})
}

// worded puts the refusal of a route about addresses into the words of the portal.
func (no *problem) worded(v *visit, where ui.Link) *problem {
	if no != nil && no.kind != asLost {
		no.say, no.do = asMachines(no.say), asMachines(no.do)
	}
	return no.back(v, where)
}

// troubles are the problems of an address. What Proxmox said about one can name hosts, so
// that is only in the log.
func (v *visit) troubles(a publicIP) (out []string) {
	for _, text := range a.Problems {
		before, said, raw := strings.Cut(text, "Proxmox says: ")
		if raw {
			text = strings.TrimSpace(cmp.Or(before, "The last work on this address stopped.") + " " + v.whyFailed(a.ID+" "+said, said))
		}
		out = append(out, asMachines(text))
	}
	return out
}

// at is the address of its page, or of one below it.
func (a publicIP) at(v *visit, below ...string) string {
	return address(append([]string{"public-ips", v.vdc.ID, a.ID}, below...)...)
}

func (a publicIP) link(v *visit) ui.Link { return ui.Link{Word: a.Address, To: a.at(v)} }

// route are the pieces of a route about it, for get and post.
func (a publicIP) route(v *visit, rest ...string) []string {
	return append([]string{"/api/v1/vdcs/", v.vdc.ID, "/public-ips/", a.ID}, rest...)
}

func (a publicIP) isResting() bool { return a.Rests != nil }

// isFree reports whether it can be put on a machine.
func (a publicIP) isFree() bool { return a.State == "held" && a.Holder == nil && !a.isResting() }

// isBusy reports whether somebody works on it. When that has stopped, there is a problem.
func (a publicIP) isBusy() bool {
	return (a.State == "attaching" || a.State == "detaching") && len(a.Problems) == 0
}

func (a publicIP) has(effect string) bool { return slices.Contains(a.Effects, effect) }

// isKnown reports whether what is open is surely all that comes in by it. Rules of others can
// let in more, and nobody knows it while the rule that refuses the rest is missing, or the
// cluster is silent.
func (a publicIP) isKnown() bool {
	return a.On == nil || len(a.AlsoOpen)+len(a.Problems) == 0 && !a.silent && !a.gone
}

// wayLost says why the machine may have no way out after its public card is gone, or "". It
// is about what only somebody inside can set.
func (a publicIP) wayLost(name string) string {
	switch {
	case a.On == nil || a.Way == nil || *a.Way != "public":
		return ""
	case a.has("BY_HAND"):
		return "If the gateway of its private card was taken off inside " + name + ", it has no way out until somebody sets it there again."
	case a.has("PRIVATE_DHCP"):
		return "If the system inside " + name + " was told to leave by the card " + a.On.Card + ", it has no way out until somebody tells it to leave by its private card again."
	}
	return ""
}

func (a publicIP) isOn(kind, number string) bool {
	return a.On != nil && a.On.Type == kind && strconv.Itoa(a.On.VMID) == number
}

// guestName is what the machine with the address is called, also when nobody lists it.
func (a publicIP) guestName() string {
	switch {
	case a.Guest != nil && *a.Guest != "":
		return *a.Guest
	case a.On != nil:
		return "Machine " + strconv.Itoa(a.On.VMID)
	}
	return ""
}

// machineOf finds the machine with an address in the list, or returns nil: it may be
// gone, or in the virtual datacenter of somebody else.
func (a publicIP) machineOf(list []machine) *machine {
	if a.On == nil || a.left {
		return nil
	}
	i := slices.IndexFunc(list, func(m machine) bool { return a.isOn(m.Kind, m.ID) })
	if i < 0 {
		return nil
	}
	return &list[i]
}

// state is how an address is, in a few words.
func (a publicIP) state() templ.Component {
	switch {
	case a.isResting():
		return ui.State(ui.Off, "Given back")
	case a.Holder != nil:
		return ui.State(ui.On, "On a load balancer")
	case a.State == "held" && len(a.Problems) > 0:
		return ui.State(ui.Care, "On no machine")
	case a.State == "held":
		return ui.State(ui.Off, "On no machine")
	case a.State == "attaching" && a.isBusy():
		return ui.State(ui.Busy, "Being put on")
	case a.State == "detaching" && a.isBusy():
		return ui.State(ui.Busy, "Being taken off")
	case a.State != "attached":
		return ui.State(ui.Care, "Not finished")
	case len(a.Problems) > 0:
		return ui.State(ui.Care, "Look at it")
	case a.has("RESTART"):
		return ui.State(ui.Busy, "Waits for a restart")
	}
	return ui.State(ui.On, "In use")
}

// who may come in by an opening, and what is what they reach.
func (o opening) who() string {
	if o.From == "" {
		return "The whole internet"
	}
	return o.From
}

func (o opening) what() string {
	if o.Proto == "icmp" {
		return "ICMP (ping)"
	}
	return protocol(o.Proto) + " " + o.Ports
}

func (o opening) short() string {
	if o.From == "" {
		return o.what() + " for the whole internet"
	}
	return o.what() + " for " + o.From
}

// openWords is what is open, in a line.
func (a publicIP) openWords() string {
	const most = 4
	more := ""
	if len(a.AlsoOpen) > 0 {
		more = ". Rules of the machine let in more"
	}
	if len(a.Open) == 0 && !a.isKnown() {
		return "You have opened nothing" + more
	}
	if len(a.Open) == 0 {
		return "Nothing is open"
	}
	var out []string
	for _, o := range a.Open[:min(len(a.Open), most)] {
		out = append(out, o.short())
	}
	if n := len(a.Open) - most; n > 0 {
		out = append(out, strconv.Itoa(n)+" more")
	}
	return strings.Join(out, ", ") + more
}

// opens says what is open to whom at a machine, for the question before.
func (a publicIP) opens(name string) (out ui.Changes) {
	for _, o := range a.Open {
		out = append(out, ui.Change{Is: ui.Text(o.reaches(name)), Sign: ui.Wakes})
	}
	if out == nil {
		out = ui.Changes{{Is: ui.Text("Nothing comes in by this address until you open something.")}}
	}
	return out
}

func (o opening) reaches(name string) string {
	return o.who() + " reaches " + o.what() + o.knownAs() + " of " + name + "."
}

// delicate are the ports of what should not be open to the whole internet: whoever finds a
// password or a hole there has the machine or its data.
var delicate = map[int]string{
	22: "SSH", 23: "Telnet", 135: "Windows", 139: "file shares", 445: "file shares", 1433: "SQL Server", 1521: "Oracle", 2375: "Docker", 2379: "etcd", 3306: "MySQL", 3389: "Remote Desktop",
	5432: "PostgreSQL", 5900: "a remote screen", 5985: "Windows", 5986: "Windows", 6379: "Redis", 6443: "Kubernetes", 9200: "Elasticsearch", 10250: "Kubernetes", 11211: "Memcached", 27017: "MongoDB",
}

// manyPorts are more than somebody opens for one service.
const manyPorts = 100

// within looks at the ports of an opening: how many there are, and which are delicate.
func (o opening) within() (n int, names []string) {
	for part := range strings.SplitSeq(strings.ReplaceAll(o.Ports, "-", ":"), ",") {
		from, to, isRange := strings.Cut(strings.TrimSpace(part), ":")
		if !isRange {
			to = from
		}
		first, err1 := strconv.Atoi(strings.TrimSpace(from))
		last, err2 := strconv.Atoi(strings.TrimSpace(to))
		if err1 != nil || err2 != nil || last < first {
			continue // the route says what is wrong
		}
		n += last - first + 1
		for port, name := range delicate {
			if port >= first && port <= last && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return n, names
}

// knownAs names what is behind the ports, when it is one of these.
func (o opening) knownAs() string {
	if _, names := o.within(); o.Proto != "icmp" && len(names) > 0 {
		return " (" + some(names) + ")"
	}
	return ""
}

// asksBack reports whether an opening is more than people mostly mean.
func (o opening) asksBack() bool {
	n, names := o.within()
	return o.Proto != "icmp" && (o.From == "" || strings.HasSuffix(o.From, "/0")) && (n >= manyPorts || len(names) > 0)
}

// openMark tells whether somebody changed the openings since a page was made.
func (a publicIP) openMark() string {
	raw, _ := json.Marshal(a.Open) // it came as JSON
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

func (a publicIP) openings() ui.Value { return ui.Value{Name: "was", Value: a.openMark()} }

// publicIPs is the list.
func publicIPs(v *visit) templ.Component {
	var (
		all  allIPs
		no   *problem
		list []machine
	)
	atOnce(func() { all, no = v.publicIPs() }, func() { list, _, _ = v.list() }) // without the list, no name is a link
	if no != nil {
		return v.failed(no)
	}
	return publicIPsPage(v, all, list)
}

// withMachine returns the address of the page, and its machine when that is in the list.
func (v *visit) withMachine() (a publicIP, m *machine, no *problem) {
	var (
		list    []machine
		partial bool
		noList  *problem
	)
	atOnce(func() { a, no = v.publicIP() }, func() { list, partial, noList = v.list() })
	m = a.machineOf(list)
	a.gone = no == nil && noList == nil && !partial && a.On != nil && m == nil && !a.left && !a.silent
	return a, m, no
}

func onePublicIP(v *visit) templ.Component {
	a, m, no := v.withMachine()
	if no != nil {
		return v.failed(no)
	}
	v.title = a.Address
	return publicIPPage(v, a, m, v.reverseOf(a))
}

// ipOn returns the address that a machine has, for other pages about it. It is nil when
// there is none, and when nobody can say.
func (v *visit) ipOn(m machine) *publicIP {
	if !v.offersPublicIPs() || !v.may("publicip.view") {
		return nil
	}
	all, _ := v.publicIPs()
	i := slices.IndexFunc(all.Addresses, func(a publicIP) bool { return a.isOn(m.Kind, m.ID) && !a.left })
	if i < 0 {
		return nil
	}
	return &all.Addresses[i]
}

// ipGoes says in a question about a machine what becomes of its public address. say has a
// %s for the address.
func (v *visit) ipGoes(m machine, sign ui.Sign, say string) ui.Changes {
	a := v.ipOn(m)
	if a == nil {
		return nil
	}
	return ui.Changes{{Is: ui.Text(fmt.Sprintf(say, a.Address)), Sign: sign}}
}

// ipOfMachine is the part on the page of a machine.
func ipOfMachine(v *visit, g guest) templ.Component {
	all, no := v.publicIPs()
	if no != nil {
		return ipPart(v, g, nil, nil, no)
	}
	m := machine{Connection: g.Connection, Kind: g.Kind, ID: g.ID, Name: g.Name, Status: g.Status}
	notes := slices.DeleteFunc(slices.Clone(all.Notes), func(n ipNote) bool { return n.Type != g.Kind || strconv.Itoa(n.VMID) != g.ID })
	return ipPart(v, g, v.ipOn(m), notes, nil)
}

// ipsInTrouble is the part on the first page. It is only there when somebody has to do
// something.
func ipsInTrouble(v *visit) templ.Component {
	all, no := v.publicIPs()
	if no != nil {
		return nil // the page of the addresses says it
	}
	wrong := slices.DeleteFunc(slices.Clone(all.Addresses), func(a publicIP) bool { return len(a.Problems) == 0 })
	if len(wrong)+len(all.Notes) == 0 {
		return nil
	}
	return ipTroublePart(v, wrong, all.Notes)
}

// mayPutOn reports whether somebody may put an address on a machine, and take it off.
func (v *visit) mayPutOn(m machine) bool { return v.may(changeIPs) && v.mayTo(m, changeCards) }

// mayTakeOff is mayPutOn for the machine that has an address. One that is in no list only
// takes the right for the virtual datacenter.
func (v *visit) mayTakeOff(m *machine) bool {
	if m == nil {
		return v.may(changeIPs) && v.may(changeCards)
	}
	return v.mayPutOn(*m)
}

// notedOf is what a page says of a copy or a restored machine.
func (v *visit) notedOf(n ipNote) *problem {
	number := strconv.Itoa(n.VMID)
	name := cmp.Or(n.Name, "Machine "+number)
	out := &problem{link: ui.Link{Word: name, To: toMachine(v.vdc.Connection, n.Type, number)}}
	switch n.About {
	case "card":
		out.say = name + " has a public card that is not its own."
		out.do = "It came from a copy, a backup or a snapshot, and could not be taken out. Do not start " + name + " before you have removed that card."
	case "way":
		out.say = name + " has no way out any more."
		out.do = "It came with a public card that was not its own. That is gone, and nobody knows which gateway its private card had before. Ask the provider to set it, or set it inside the machine."
	case "start":
		_, why, _ := strings.Cut(n.Message, " was not started: ")
		if _, raw, found := strings.Cut(why, "Proxmox says: "); found {
			why = v.whyFailed(number+" "+raw, raw)
		}
		out.say, out.do = name+" was restored and not started.", strings.TrimSpace(asMachines(why)+" Look at its public address before you start it.")
	default:
		out.say = asMachines(sentence(n.Message))
	}
	return out
}

// waysOut are the two ways out of a machine with a public address.
func waysOut(now string) ui.Pick {
	p := ui.Pick{Name: "way", Label: "Its way out", Required: true, Choices: []ui.Choice{
		{Value: "public", Word: "By the public address", Under: "The usual choice. It answers and leaves by this address. In its private network it then reaches only its own subnet."},
		{Value: "own", Word: "As now, by its private network", Under: "For a machine behind a VPN or with routes of its own. Nothing works by the public address until somebody has pasted a few lines inside the machine."},
	}}
	for i := range p.Choices {
		p.Choices[i].Chosen = p.Choices[i].Value == cmp.Or(now, "public")
	}
	return p
}

// planAt is the page that shows what happens when an address is put on a machine.
func (a publicIP) planAt(v *visit, kind, number, way string) string {
	return a.at(v, "machine", kind, number) + "?way=" + url.QueryEscape(way)
}

// lacksIPs is why somebody can change nothing about the addresses here, or nil.
func (v *visit) lacksIPs() *problem {
	switch {
	case !v.may(changeIPs):
		return v.lacks(changeIPs)
	case !v.offersPublicIPs():
		return &problem{status: http.StatusNotFound, kind: asPage, say: noPublicIPs, do: "Ask the provider for them.", link: toPublicIPs}
	}
	return nil
}

const noPublicIPs = "The provider has not opened public addresses here."
