package firewall

import (
	"cmp"
	"net/http"
	"net/url"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
)

// level answers with the options of a cluster, node or guest, or with its rules.
func level(base func(*request) string) func(*request) error {
	return func(r *request) error {
		switch r.R.URL.Query().Get("type") {
		case "", "options":
			return r.passed(base(r) + "/options")
		case "rules":
			rows, err := r.source().rows(r.Context(), base(r)+"/rules")
			if err != nil {
				return err
			}
			return r.JSON(http.StatusOK, rows)
		}
		return bad("Invalid type")
	}
}

func setOptions(base func(*request) string) func(*request) error {
	return func(r *request) error {
		in, err := r.body()
		if err != nil {
			return err
		}
		return r.change("PUT", base(r)+"/options", optionsForm(in), http.StatusOK, updated)
	}
}

func optionsForm(in loose.Object) proxmox.Form {
	form := proxmox.Form{}
	for _, key := range []string{"enable", "policy_in", "policy_out", "log_level_in", "log_level_out"} {
		if in[key] != nil {
			form.Add(key, pveform.Text(in[key]))
		}
	}
	return form
}

func addRule(list func(*request) string) func(*request) error {
	return func(r *request) error {
		in, err := r.body()
		if err != nil {
			return err
		}
		if ofAddress(text(in, "comment")) {
			return errMarked
		}
		return r.change("POST", list(r), newRuleForm(in), http.StatusCreated, created)
	}
}

func newRuleForm(in loose.Object) proxmox.Form {
	text := func(key, usual string) string {
		if in[key] == nil {
			return usual
		}
		return pveform.Text(in[key])
	}
	form := proxmox.Form{{"type", text("type", "")}, {"action", text("action", "")}, {"enable", text("enable", "1")}}
	setIf(&form, in, "source", "dest", "proto", "dport", "sport", "macro", "group", "iface", "log", "comment")
	if pos, _ := loose.Numeric(in["pos"]); pos > 0 {
		form.Add("pos", pveform.Text(in["pos"]))
	}
	return form
}

// at is the path of the rule a request names by its position.
func at(list func(*request) string, r *request) string {
	return list(r) + "/" + proxmox.Escape(r.Param("pos"))
}

func changeRule(list func(*request) string, answer object) func(*request) error {
	return func(r *request) error {
		in, err := r.body()
		if err != nil {
			return err
		}
		if ofAddress(text(in, "comment")) {
			return errMarked
		}
		form := ruleForm(in)
		if in["digest"] != nil { // of the list the caller saw, which Node did not take
			form.Add("digest", pveform.Text(in["digest"]))
		} else if r.digest != "" {
			form.Add("digest", r.digest)
		}
		return r.change("PUT", at(list, r), form, http.StatusOK, answer)
	}
}

// ruleForm changes a rule. Proxmox keeps a field the form leaves out, so an
// emptied one goes into "delete".
func ruleForm(in loose.Object) proxmox.Form {
	form := proxmox.Form{}
	setIf(&form, in, "type", "action")
	if in["enable"] != nil {
		form.Add("enable", pveform.Text(in["enable"]))
	}
	var cleared []string
	for _, key := range []string{"source", "dest", "proto", "dport", "sport", "macro", "iface", "log", "comment"} {
		if in[key] == "" {
			cleared = append(cleared, key)
		}
		setIf(&form, in, key)
	}
	if len(cleared) > 0 {
		form.Add("delete", strings.Join(cleared, ","))
	}
	if in["moveto"] != nil {
		form.Add("moveto", pveform.Text(in["moveto"]))
	}
	return form
}

func removeRule(list func(*request) string, answer object) func(*request) error {
	return func(r *request) error {
		path := at(list, r)
		if digest := cmp.Or(r.R.URL.Query().Get("digest"), r.digest); digest != "" { // as above
			path += "?digest=" + url.QueryEscape(digest)
		}
		return r.change("DELETE", path, nil, http.StatusOK, answer)
	}
}
