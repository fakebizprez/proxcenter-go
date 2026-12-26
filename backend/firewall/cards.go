package firewall

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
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
	config, err := proxmox.Get[object](r.Context(), r.Proxmox, r.conn, path)
	if err != nil {
		return err
	}
	form := proxmox.Form{}
	for i := range maxCards {
		name := "net" + strconv.Itoa(i)
		if line, ok := config[name].(string); ok {
			form.Add(name, cardWith(line, on))
		}
	}
	if len(form) == 0 {
		return r.JSON(http.StatusOK, updated)
	}
	if _, err := r.Proxmox.PVE(r.Context(), r.conn, proxmox.Request{Method: "PUT", Path: path, Body: form}); err != nil {
		return err
	}
	w.cardsSet(r.conn, kind, vmid, on)
	return r.JSON(http.StatusOK, updated)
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
