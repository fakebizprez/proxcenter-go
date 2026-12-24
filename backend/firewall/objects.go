package firewall

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
)

// The answers to a change.
var (
	created = object{"status": "created"}
	updated = object{"status": "updated"}
	deleted = object{"status": "deleted"}
	done    = object{"success": true}
)

// change sends one change to Proxmox and answers.
func (r *request) change(method, path string, form proxmox.Form, status int, answer object) error {
	q := proxmox.Request{Method: method, Path: path}
	if form != nil {
		q.Body = form
	}
	if _, err := r.Proxmox.PVE(r.Context(), r.conn, q); err != nil {
		return err
	}
	return r.JSON(status, answer)
}

// body reads the body of a change. Node checks no types in it, so it goes to
// Proxmox as the text JavaScript makes of it.
func (r *request) body() (loose.Object, error) { return loose.Read(r.R.Body) }

// remove deletes what is at a path.
func remove(path func(*request) string, answer object) func(*request) error {
	return func(r *request) error { return r.change("DELETE", path(r), nil, http.StatusOK, answer) }
}

func aliasPath(r *request) string {
	return "/cluster/firewall/aliases/" + proxmox.Escape(r.Param("name"))
}

func setPath(r *request) string {
	return "/cluster/firewall/ipset/" + proxmox.Escape(r.Param("ipsetName"))
}

func entryPath(r *request) string { return setPath(r) + "/" + proxmox.Escape(r.Param("cidr")) }

func groupPath(r *request) string {
	return "/cluster/firewall/groups/" + proxmox.Escape(r.Param("groupName"))
}

// source reads the firewall of a cluster.
type source struct {
	client *proxmox.Client
	conn   proxmox.Connection
	log    *slog.Logger
}

func (r *request) source() source { return source{r.Proxmox, r.conn, r.Log} }

// rows reads a list, which is empty when Proxmox says null.
func (s source) rows(ctx context.Context, path string) ([]object, error) {
	rows, err := proxmox.Get[[]object](ctx, s.client, s.conn, path)
	if err == nil && rows == nil {
		rows = []object{}
	}
	return rows, err
}

func (s source) aliases(ctx context.Context) ([]object, error) {
	return s.rows(ctx, "/cluster/firewall/aliases")
}

func (s source) sets(ctx context.Context) ([]object, error) {
	return s.filled(ctx, "/cluster/firewall/ipset", "name", "members")
}

func (s source) groups(ctx context.Context) ([]object, error) {
	return s.filled(ctx, "/cluster/firewall/groups", "group", "rules")
}

// filled lists objects with what each of them holds. One that cannot be read
// comes without it.
func (s source) filled(ctx context.Context, path, name, content string) ([]object, error) {
	rows, err := s.rows(ctx, path)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		called, _ := row[name].(string)
		if called == "" || called == "." || called == ".." {
			continue // no path leads there
		}
		held, err := s.rows(ctx, path+"/"+proxmox.Escape(called))
		if err != nil {
			s.log.Warn("cannot read a firewall object", "path", path, "name", called, "error", err)
			continue
		}
		row[content] = held
	}
	return rows, nil
}

func listAliases(r *request) ([]object, error) { return r.source().aliases(r.Context()) }
func listSets(r *request) ([]object, error)    { return r.source().sets(r.Context()) }
func listGroups(r *request) ([]object, error)  { return r.source().groups(r.Context()) }

// setIf adds a field that JavaScript takes for true.
func setIf(f *proxmox.Form, o loose.Object, keys ...string) {
	for _, key := range keys {
		if v := o[key]; loose.Truthy(v) {
			f.Add(key, pveform.Text(v))
		}
	}
}

func addAlias(r *request) error {
	in, err := r.body()
	if err != nil {
		return err
	}
	form := proxmox.Form{{"name", pveform.Field(in, "name")}, {"cidr", pveform.Field(in, "cidr")}}
	setIf(&form, in, "comment")
	return r.change("POST", "/cluster/firewall/aliases", form, http.StatusCreated, created)
}

func changeAlias(r *request) error {
	in, err := r.body()
	if err != nil {
		return err
	}
	form := proxmox.Form{{"cidr", pveform.Field(in, "cidr")}}
	setIf(&form, in, "comment")
	return r.change("PUT", aliasPath(r), form, http.StatusOK, updated)
}

// addNamed adds an IP set or a security group, which have a name and a comment.
func addNamed(path, name string) func(*request) error {
	return func(r *request) error {
		in, err := r.body()
		if err != nil {
			return err
		}
		form := proxmox.Form{{name, pveform.Field(in, name)}}
		setIf(&form, in, "comment")
		return r.change("POST", path, form, http.StatusCreated, created)
	}
}

// commentSet changes the comment of an IP set. Proxmox has no call for it, but
// renaming a set to its own name writes the comment.
func commentSet(r *request) error {
	in, _ := r.body() // what cannot be read has no comment, and clears it as in Node
	comment, ok := in["comment"].(string)
	if !ok && in["comment"] != nil {
		return bad("comment must be a string")
	}
	name := r.Param("ipsetName")
	return r.change("POST", "/cluster/firewall/ipset", proxmox.Form{{"name", name}, {"rename", name}, {"comment", comment}}, http.StatusOK, done)
}

func addEntry(r *request) error {
	in, err := r.body()
	if err != nil {
		return err
	}
	form := proxmox.Form{{"cidr", pveform.Field(in, "cidr")}}
	setIf(&form, in, "comment")
	if loose.Truthy(in["nomatch"]) {
		form.Add("nomatch", "1")
	}
	return r.change("POST", setPath(r), form, http.StatusCreated, created)
}

// passed reads something that goes to the caller as it is.
func (r *request) passed(path string) error {
	raw, err := r.Proxmox.PVE(r.Context(), r.conn, proxmox.Request{Path: path})
	if err != nil {
		return err
	}
	if raw == nil {
		raw = json.RawMessage("null")
	}
	return r.JSON(http.StatusOK, raw)
}
