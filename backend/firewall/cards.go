package firewall

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

const maxCards = 32

// setCards turns the firewall of every network card of a guest on or off. The
// guest is filtered only when its options are on as well.
func (w *watch) setCards(r *request) error {
	in, err := r.body()
	if err != nil {
		return err
	}
	on := loose.Truthy(in["enable"])
	if wall, err := r.wall(); err != nil {
		return err
	} else if wall != nil && !on {
		return walledRefusal(fmt.Sprintf(needsIt, "the firewall of its cards"))
	}
	kind, vmid := r.Param("vmType"), r.Param("vmid")
	path := pathOf(kind, r.Param("node"), vmid) + "/config"
	public, err := held.Networks(r.Context(), r.DB, r.conn.ID)
	if err != nil {
		return err
	}
	written := false
	for range 5 {
		if written, err = r.writeCards(path, on, len(public) > 0); err == nil || !isClash(err) {
			break
		}
	}
	if err != nil {
		return err
	}
	if written {
		w.cardsSet(r.conn, kind, vmid, on)
	}
	return r.JSON(http.StatusOK, updated)
}

// writeCards writes the lines of all cards again, each with its firewall on or off. bound
// says that this must fail when somebody has changed the guest since they were read:
// otherwise a card with a public address could come back that was just taken out.
func (r *request) writeCards(path string, on, bound bool) (written bool, err error) {
	config, err := proxmox.Get[object](r.Context(), r.Proxmox, r.conn, path)
	if err != nil {
		return false, err
	}
	form := proxmox.Form{}
	for i := range maxCards {
		name := "net" + strconv.Itoa(i)
		if line, ok := config[name].(string); ok {
			form.Add(name, cardWith(line, on))
		}
	}
	if len(form) == 0 {
		return false, nil
	}
	if digest := loose.Text(config["digest"]); bound && digest != "" {
		form.Add("digest", digest)
	}
	_, err = r.Proxmox.PVE(r.Context(), r.conn, proxmox.Request{Method: "PUT", Path: path, Body: form})
	return true, err
}

// cardWith writes a card with its firewall on or off. The model, name and
// address come first, and an option without a value is lost, as in Node.
func cardWith(line string, on bool) string {
	var options [][2]string
	set := func(name, value string) {
		if i := slices.IndexFunc(options, func(o [2]string) bool { return o[0] == name }); i >= 0 {
			options[i][1] = value
			return
		}
		options = append(options, [2]string{name, value})
	}
	for option := range strings.SplitSeq(line, ",") {
		if name, value, ok := strings.Cut(option, "="); ok {
			set(name, value)
		}
	}
	if on {
		set("firewall", "1")
	} else {
		set("firewall", "0")
	}
	var first, rest []string
	for _, o := range options {
		text := o[0] + "=" + o[1]
		if slices.Contains([]string{"virtio", "e1000", "rtl8139", "vmxnet3", "name", "hwaddr"}, o[0]) {
			first = append(first, text)
		} else {
			rest = append(rest, text)
		}
	}
	return strings.Join(append(first, rest...), ",")
}
