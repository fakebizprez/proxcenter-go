package portal

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// What a new machine starts with. Each is a page of its own, because each needs
// other things typed.
const (
	withImage     = "image"
	withBlueprint = "blueprint"
	withNothing   = "blank" // an empty disk, only where the virtual datacenter allows it
)

// init adds the two pages for a new machine, and the one that follows how it is
// made. The first page asks. The second one has settled everything, also the host
// and the number, and shows it once more. What it sends is kept in the page and
// never worked out again, so the same form sent twice makes one machine.
//
// The networks, storages and limits of the virtual datacenter come with the list of
// them, which every page has already.
func init() {
	const connection = "/api/v1/connections/{id}"
	lists := []string{"GET /api/v1/templates/catalog", "GET /api/v1/templates/blueprints"}
	add(area{path: "machines/new", title: "New machine", needs: "vm.create", wide: true, pages: []page{
		{show: askMachine, asks: lists},
		{at: "{vdc}/{from}", show: askMachine, send: sendMachine, asks: append([]string{
			"GET " + connection + "/vdc-placement", "GET " + connection + "/cluster/nextid", "GET " + connection + "/nodes/{node}/storage/{storage}/content",
			"GET /api/v1/templates/hardware-hints", "GET /api/v1/vdcs/{id}/vnets/{vnet}/ipam/next-free",
			"POST /api/v1/templates/deploy", "POST " + connection + "/guests/{type}/{node}",
		}, lists...)},
		{at: "made/{deployment}", show: showMade, asks: []string{"GET /api/v1/templates/deployments/{id}", "GET /api/v1/vdcs/{id}/vnets/{vnet}/ipam"}},
	}, words: map[string]words{
		"VDC_PLACEMENT_UNAVAILABLE": {say: "No host can take a new machine right now.", do: "Try again in a moment.", sure: true},
		"NUMBER_TAKEN":              {say: numberTaken.say, do: numberTaken.do, sure: true, taken: true},
	}})
}

// toMachines is the list that a new machine will be in.
var toMachines = ui.Link{Word: "Machines", To: address("machines")}

// askMachine shows the first page, or the second one again after a refusal.
func askMachine(v *visit) templ.Component {
	from := cmp.Or(v.param("from"), withImage)
	if no := v.mayMake(from); no != nil {
		return v.failed(no)
	}
	if v.form.Has("plan") {
		return review(v, from, "")
	}
	if len(v.vdc.joinable()) == 0 && from != withNothing {
		return noNetworkPage(v)
	}
	o, no := v.offers(from)
	if no != nil {
		return v.failed(no)
	}
	return newMachinePage(v, o)
}

// mayMake says why somebody can make no machine here, or none in this way. The
// routes decide it once more. This is only so that nobody fills in a form for
// nothing.
func (v *visit) mayMake(from string) *problem {
	switch {
	case !slices.Contains([]string{withImage, withBlueprint, withNothing}, from):
		return &problem{status: http.StatusNotFound, say: "There is no such page.", link: ui.Link{Word: "New machine", To: address("machines", "new")}}
	case !v.mayWide("vm.create"):
		no := &problem{status: http.StatusForbidden, say: "Your role does not allow this.", do: v.whoGives("vm.create"), link: toMachines}
		if v.may("vm.create") {
			no.do = "You hold it for " + v.vdc.Name + " only. A new machine takes it for the whole tenant. An administrator of " + v.tenant.Name + " can give it to you under “People”."
		}
		return no
	case from == withNothing && !v.vdc.AllowBlankVMs:
		return &problem{status: http.StatusForbidden, say: "Your provider allows no machines without an image here.", link: ui.Link{Word: "Make one from an image", To: address("machines", "new")}}
	}
	return nil
}

// sendMachine takes the first page and answers with the second one, or takes that
// one and makes the machine.
func sendMachine(v *visit) templ.Component {
	noKeys := v.onlyPublicKeys()
	switch {
	case v.form.Has("change"):
		v.form.Del("change")
		return askMachine(v)
	case v.form.Has("plan"):
		return makeMachine(v)
	}
	if no := v.mayMake(v.param("from")); no != nil {
		return v.failed(no)
	}
	return review(v, v.param("from"), noKeys)
}

// review settles what was typed and shows it. noKeys is what was wrong with the keys.
func review(v *visit, from, noKeys string) templ.Component {
	o, no := v.settle(from, noKeys)
	if no != nil {
		v.form.Del("plan") // back to the first page
		return v.again(no)
	}
	v.title = "Make " + o.name + "?"
	return reviewPage(v, o)
}

// plan is what the second page sends. It is sealed there.
type plan struct {
	Image            bool // copied from one, otherwise made with an empty disk
	Connection, Node string
	Number           int
	Name             string
	Gateway          string // of a network where somebody has to type the address in
	Body             json.RawMessage
}

// makeIt is the form of the second page: what was typed, and what became of it. Its
// key is that of the first page. A browser that goes back to the second one sends the
// first form again and gets another number, and then the key still says that the
// machine was made.
func (v *visit) makeIt(o order) ui.Post {
	sent, _ := json.Marshal(o.plan) // these values always can
	values := maps.Clone(v.form)
	values.Set("plan", string(sent))
	return v.sealed(values, v.key())
}

// changeIt leads back to the first page, as it was typed.
func (v *visit) changeIt() ui.Post {
	values := maps.Clone(v.form)
	values.Del("plan")
	values.Set("change", "yes")
	return v.sealed(values)
}

func makeMachine(v *visit) templ.Component {
	var p plan
	if err := json.Unmarshal([]byte(v.typed("plan")), &p); err != nil {
		return v.failed(&problem{status: http.StatusBadRequest, say: "This form cannot be read.", link: ui.Link{Word: "Open it again", To: v.here()}})
	}
	if p.Image {
		made, no := ask[data[struct{ DeploymentID string }]](v, post("/api/v1/templates/deploy").with(p.Body).once())
		if no != nil {
			return v.machineNotMade(p, no)
		}
		return v.goTo(address("machines", "new", "made", made.Data.DeploymentID))
	}
	made, no := ask[struct{ AllocatedIPs []string }](v, post("/api/v1/connections/", p.Connection, "/guests/", "qemu", "/", p.Node).with(p.Body).once())
	if no != nil {
		return v.machineNotMade(p, no)
	}
	more := "It takes a few seconds."
	if len(made.AllocatedIPs) > 0 {
		more = "Its address is " + strings.Join(made.AllocatedIPs, ", ") + ", with the gateway " + p.Gateway + ". Type them in while you install the system, because this network gives out none by itself."
	}
	return v.done(address("machines", p.Connection, "qemu", strconv.Itoa(p.Number)), p.Name+" is being made.", more)
}

// unsure is where a form keeps the number of a machine when nobody knows whether it
// was made.
const unsure = "unsure"

// stillUnsure carries that number through the first page.
func (v *visit) stillUnsure() []ui.Value {
	if number := v.typed(unsure); number != "" {
		return []ui.Value{{Name: unsure, Value: number}}
	}
	return nil
}

// machineNotMade is again for a machine. Once nobody knew whether the one with this number
// was made, a number that is taken is most likely that of this machine. Then the page
// offers no other number, because that would make a second one. settle keeps to the
// number until then.
func (v *visit) machineNotMade(p plan, no *problem) templ.Component {
	number := strconv.Itoa(p.Number)
	if no.taken && v.typed(unsure) == number {
		return v.failed(&problem{status: http.StatusConflict, say: "There is a machine with the number " + number + " already.",
			do: "It is most likely the one from before. Look at it before you make another one.", link: toMachines})
	}
	if no.kind == asLost || no.kind == asUnknown && no.about.ID == number {
		v.form.Set(unsure, number)
	}
	return v.again(no)
}

// making is a machine that is copied from an image, as the server keeps the record
// of it.
type making struct {
	Name       string `json:"vmName"`
	Number     int    `json:"vmid"`
	Connection string `json:"connectionId"`
	Image      string `json:"imageSlug"`
	Status     string
	Step       string `json:"currentStep"`
	Error      string
	Made       *bool `json:"guestMade"` // after a failure. nil when nobody knows.
	Config     struct {
		Hardware  struct{ NetworkBridge string }
		CloudInit *struct {
			User string `json:"ciuser"`
		}
	}

	// Once it is there.
	address, user string
	// After a failure.
	why, now string
}

func (m making) runs() bool { return m.Status != "completed" && m.Status != "failed" }

// there reports whether a machine that was not finished is there all the same.
func (m making) there() bool { return m.Status == "failed" && m.Made != nil && *m.Made }

// starts reports whether only the start is left to do.
func (m making) starts() bool { return m.Step == "starting" }

// showMade follows a machine until it is there.
func showMade(v *visit) templ.Component {
	found, no := ask[data[making]](v, get("/api/v1/templates/deployments/", v.param("deployment")))
	if no != nil {
		return v.failed(no)
	}
	m := found.Data
	if m.Name == "" {
		m.Name = "Machine " + strconv.Itoa(m.Number)
	}
	if m.Status == "completed" {
		m.address = v.addressOf(m)
		if m.Config.CloudInit != nil {
			if m.user = m.Config.CloudInit.User; m.user == "" {
				m.user = usualUser(m.Image)
			}
		}
	}
	if m.Status == "failed" {
		v.explain(&m)
	}
	v.title = m.heading()
	return madePage(v, m)
}

func (m making) heading() string {
	switch m.Status {
	case "completed":
		return m.Name + " is ready"
	case "failed":
		if m.starts() {
			return m.Name + " is there, but its start failed"
		}
		return m.Name + " was not finished"
	}
	return m.Name + " is being made"
}

// addressOf is the address that a machine got in a network where the server gives
// them out. It is "" when that is not known.
func (v *visit) addressOf(m making) string {
	i := slices.IndexFunc(v.vdcs, func(d vdc) bool { return d.Connection == m.Connection })
	if i < 0 {
		return ""
	}
	n := slices.IndexFunc(v.vdcs[i].Networks, func(n vdcNetwork) bool { return n.Key == m.Config.Hardware.NetworkBridge && n.managed() })
	if n < 0 {
		return ""
	}
	given, no := ask[data[struct {
		Allocations []struct {
			IP   string
			VMID int
			VM   *struct{ Name string } // only of this cluster and pool
		}
	}]](v, get("/api/v1/vdcs/", v.vdcs[i].ID, "/vnets/", v.vdcs[i].Networks[n].ID, "/ipam"))
	if no != nil {
		return ""
	}
	for _, a := range given.Data.Allocations {
		if a.VMID == m.Number && a.VM != nil {
			return a.IP
		}
	}
	return ""
}

// steps are what happens to a machine that is copied from an image.
func (m making) steps() (out ui.Steps) {
	all := []struct {
		at   []string // the steps of the server
		what string
	}{
		{[]string{"pending", "downloading"}, "Fetch the image"},
		{[]string{"creating"}, "Make the machine"},
		{[]string{"configuring"}, "Set it up"},
	}
	if m.starts() { // the record does not say before whether it will
		all = append(all, struct {
			at   []string
			what string
		}{[]string{"starting"}, "Start it"})
	}
	now := slices.IndexFunc(all, func(s struct {
		at   []string
		what string
	}) bool {
		return slices.Contains(s.at, m.Step)
	})
	for i, s := range all {
		step := ui.Step{Is: ui.On, Word: "Done", What: s.what}
		switch {
		case m.Status == "completed" || i < now:
		case i > now:
			step.Is, step.Word = ui.Off, "Waits"
		case m.Status == "failed":
			step.Is, step.Word = ui.Wrong, "Failed"
		default:
			step.Is, step.Word = ui.Busy, "Runs"
		}
		out = append(out, step)
	}
	return out
}

// whyNot is what a record says about its end that people can do something about. All
// else can name hosts, as words of Proxmox do.
var whyNot = []sentenceLike{
	{regexp.MustCompile(`(VM|CT) \d+ already exists`), words{say: numberTaken.say, do: "Make another one, and it gets another number."}},
	{regexp.MustCompile(`^IP (\S+) is not available`), words{say: "The address $1 is taken by now.", do: "Make another one, and it gets another address."}},
	{regexp.MustCompile(`^Subnet \S+ is full`), words{say: "There is no free address left in the network.", do: "Choose another one, or delete a machine there."}},
	{regexp.MustCompile(`^The source image changed`), words{say: "Somebody changed the image meanwhile.", do: "Make another one."}},
	{regexp.MustCompile(`^(No active, writable|Storage ')`), words{say: "There is no storage that can take this image.", do: "Choose another image, or ask the provider."}},
}

// explain says why a machine was not finished, and what is left of it.
func (v *visit) explain(m *making) {
	number := strconv.Itoa(m.Number)
	switch {
	case m.Made == nil:
		m.now = "Nobody knows whether " + m.Name + " was made. Look under “Machines” whether number " + number + " is there before you make another one."
	case !*m.Made:
		m.now = "Nothing was made."
	case m.starts():
		m.now = m.Name + " has the number " + number + " and is set up. Open it, and start it if it does not run."
	default:
		m.now = m.Name + " is there with the number " + number + ", but it is not set up. Delete it before you make another one."
	}
	w, known := inWords(append(slices.Clone(whyNot), proxmox...), m.Error)
	if !known {
		hidden := v.hides("a machine was not finished, and a page of the portal says so", "deployment", v.param("deployment"), "step", m.Step, "text", m.Error)
		w = words{say: "Something went wrong.", do: "If you ask the provider, name the number " + hidden + "."}
	}
	m.why, m.now = w.say, strings.TrimSpace(m.now+" "+w.do)
}
