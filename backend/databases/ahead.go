package databases

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// This file says in words what an order, a change or a deletion would do, for a person who
// is asked before it. The words are made where the work is known. Nothing is changed.

// orderAhead is what an order comes to.
type orderAhead struct {
	Platform string `json:"platform"` // its name, because an id says nothing
	Costs    string `json:"costs,omitempty"`
}

// changeAhead is what a change does beside what it asks for.
type changeAhead struct {
	TakenOff []string `json:"takenOff,omitempty"` // the list of who may connect
	Left     []string `json:"left,omitempty"`     // what becomes of a change that stopped before
	Costs    string   `json:"costs,omitempty"`
}

// inQuery reads what somebody wants from the query of a GET, such as ?size=large. Each value
// is what the body has there, and a text stands as it is. It returns false when there is
// nothing of it.
func inQuery(q url.Values, to any, texts, others []string) (bool, error) {
	body := map[string]json.RawMessage{}
	for _, name := range others {
		if q.Has(name) {
			body[name] = json.RawMessage(q.Get(name))
		}
	}
	for _, name := range texts {
		if q.Has(name) {
			body[name], _ = json.Marshal(q.Get(name)) // cannot fail: it is a text
		}
	}
	if len(body) == 0 {
		return false, nil
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return true, wrong("", "The request cannot be read: "+err.Error())
	}
	return true, api.Strict(bytes.NewReader(raw), to)
}

// lookAtOrder says what the order in the query of a GET comes to, and who it lets in. It
// needs the right to give that order, and refuses what the order would be refused for. The
// list of who may connect can also stand alone.
func lookAtOrder(c *api.Call, v vdc.Place, of []offer) (lets []string, _ *orderAhead, err error) {
	var w wanted
	q := c.R.URL.Query()
	if there, err := inQuery(q, &w, []string{"platform", "name", "version", "size"}, []string{"storageGb", "instances", "allowed"}); err != nil || !there {
		return nil, nil, err
	}
	if _, err := vdc.May(c, manages, v.ID); err != nil {
		return nil, nil, err
	}
	var ahead *orderAhead
	if !q.Has("platform") {
		err = w.Allowed.check()
	} else if err = w.check(); err == nil {
		ahead, err = w.ahead(c, v, of)
	}
	if err == nil {
		lets, err = w.Allowed.inWords(c.Context(), c.Kit, v.ID)
	}
	return lets, ahead, err
}

func (w *wanted) ahead(c *api.Call, v vdc.Place, of []offer) (*orderAhead, error) {
	if !slices.ContainsFunc(of, func(o offer) bool { return o.Platform == w.Platform }) {
		return nil, errNoOffer
	}
	p, err := find(c.Context(), c.DB, w.Platform, "")
	if err != nil {
		return nil, err
	}
	d := &database{}
	if err := p.make(w, d); err != nil {
		return nil, err
	}
	paid, err := pricesFor(c.Context(), c.Kit, v.ID)
	return &orderAhead{Platform: p.Name, Costs: paid.month(d.Size, d.StorageGB, d.Instances)}, err
}

// lookAtChange is lookAtOrder for a change of a database.
func lookAtChange(c *api.Call, v vdc.Place, d *database) (lets []string, _ *changeAhead, err error) {
	var w change
	if there, err := inQuery(c.R.URL.Query(), &w, []string{"size", "image"}, []string{"allowed", "storageGb", "instances"}); err != nil || !there {
		return nil, nil, err
	}
	if _, err := vdc.May(c, manages, v.ID); err != nil {
		return nil, nil, err
	}
	next, err := w.tried(c, d)
	if err != nil {
		return nil, nil, err
	}
	out := &changeAhead{}
	if w.Allowed != nil {
		if lets, err = w.Allowed.inWords(c.Context(), c.Kit, v.ID); err != nil {
			return nil, nil, err
		}
		n, err := namesFor(c.Context(), c.Kit, v.ID, []*database{d})
		if err != nil {
			return nil, nil, err
		}
		out.TakenOff = allowed{Addresses: without(d.Allowed.Addresses, w.Allowed.Addresses), Networks: without(d.Allowed.Networks, w.Allowed.Networks), Shared: d.Allowed.Shared && !w.Allowed.Shared}.called(n)
	}
	last, err := workOf(c.Context(), c.Kit, d, false)
	if err == nil && last != nil && last.Status == k8sruns.Running {
		err = errBusy
	}
	if err != nil {
		return nil, nil, err
	}
	out.Left = d.left(next, w.work(), last)
	size, instances := d.has()
	if out.Costs = "as before"; next.Size != size || next.Instances != instances || next.StorageGB != d.StorageGB {
		paid, err := pricesFor(c.Context(), c.Kit, v.ID)
		if err != nil {
			return nil, nil, err
		}
		if out.Costs = paid.month(next.Size, next.StorageGB, next.Instances); out.Costs != "" {
			out.Costs += ", and " + paid.sum(size, d.StorageGB, instances) + " before"
		}
	}
	return lets, out, nil
}

// left says what becomes of an earlier change that stopped, now that another one makes next
// of the database. What found no room is given up. The rest is done with this change,
// because each writes all that the row says.
func (d *database) left(next *database, work string, last *k8sruns.View) (out []string) {
	size, instances := d.has()
	if d.Size != size && next.Size != d.Size {
		out = append(out, "the size "+d.Size.Name+" found no room, and is given up")
	}
	if d.Instances != instances && next.Instances != d.Instances {
		out = append(out, fmt.Sprintf("%d instances found no room, and are given up", d.Instances))
	}
	stopped := last != nil && last.Status != k8sruns.Done
	if stopped && d.HasRoom && d.Work != work && works[d.Work].state == "changing" {
		out = append(out, "“"+works[d.Work].title+"” stopped, and is done with this change")
	}
	return out
}

// deletion says what becomes of the data when a database is deleted now. shown is how it
// is, and keep is for how many days its platform keeps the backups, or 0 when nobody knows.
func (d *database) deletion(shown view, keep int) []string {
	days := fmt.Sprintf("%d days", keep)
	switch keep {
	case 0:
		days = "some days"
	case 1:
		days = "1 day"
	}
	stay := "Its backups stay for " + days + ", and until then a person can make a new database from them."
	switch {
	case d.Kept != nil:
		return []string{"It is deleted already. Nothing more happens, and its backups stay as they are."}
	case shown.State == "deleting":
		return []string{"It is being deleted already. Nothing more happens than that."}
	case d.Ready == nil && shown.Backups.From == nil:
		return []string{"It was never ready, so nothing of it stays, also no backup."}
	case d.Ready == nil:
		return []string{"It was never ready, so it takes no last backup.", stay}
	case d.Deleted != nil && d.From == nil:
		return []string{"Its deletion has begun already, so it takes no last backup.", "It has no backup, so nothing of its data stays."}
	case d.Deleted != nil:
		return []string{"Its deletion has begun already, so it takes no last backup.", stay}
	}
	return []string{"It takes a last backup first. When that fails, nothing is deleted.", stay}
}
