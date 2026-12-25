package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// GraphicsCard is one in a node, with the guests that have it.
type GraphicsCard struct {
	Key         string `json:"key"`
	Cluster     string `json:"connId"`
	ClusterName string `json:"connectionName"`
	Node        string `json:"node"`
	Address     string `json:"id"`
	Vendor      string `json:"vendorName"`
	Name        string `json:"deviceName"`
	Kind        string `json:"kind"` // gpu, or console for a chip that only shows the console
	Alone       bool   `json:"iommuIsolated"`
	Split       *struct {
		Mode string `json:"mode"`
	} `json:"vgpu"` // it is handed out in parts
	Guests []CardGuest `json:"vms"`
}

// CardGuest is a guest that has a graphics card. Hidden is one the user may not
// see.
type CardGuest struct {
	VMID   string `json:"vmid"`
	Name   string `json:"vmName"`
	Status string `json:"vmStatus"`
	Slot   string `json:"hostpci"`
	Hidden bool   `json:"hidden"`
}

// GraphicsCards lists the graphics cards of every cluster. problems name the
// clusters that cannot be read.
func (c *Client) GraphicsCards(ctx context.Context) (cards []GraphicsCard, problems []string, err error) {
	a, err := read[struct {
		Cards    []GraphicsCard `json:"devices"`
		Clusters []struct {
			Name  string `json:"name"`
			Error string `json:"error"`
		} `json:"connections"`
	}](ctx, c, "/api/v1/gpu")
	for _, d := range a.Cards {
		if d.Kind == "gpu" {
			cards = append(cards, d)
		}
	}
	for _, k := range a.Clusters {
		if k.Error != "" {
			problems = append(problems, k.Name)
		}
	}
	return cards, problems, err
}

// CardTaker is a guest that can get a card.
type CardTaker struct {
	VMID   string `json:"vmid"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// CardTakers lists the guests on the node of a card that can get it.
func (c *Client) CardTakers(ctx context.Context, d GraphicsCard) ([]CardTaker, error) {
	out, err := read[[]CardTaker](ctx, c, "/api/v1/gpu/actions/candidates?deviceKey="+url.QueryEscape(d.Key))
	return out, cardRefusal(err)
}

// CardPart is a part a card can still hand out.
type CardPart struct {
	Type string  `json:"type"`
	Name string  `json:"name"`
	Free float64 `json:"available"`
}

// CardParts lists the parts of a card that is handed out in parts.
func (c *Client) CardParts(ctx context.Context, d GraphicsCard) ([]CardPart, error) {
	out, err := read[[]CardPart](ctx, c, "/api/v1/gpu/actions/profiles?deviceKey="+url.QueryEscape(d.Key))
	return out, cardRefusal(err)
}

const cardActions = "/api/v1/gpu/actions"

// GiveCard gives a card, or a part of it, to a guest. waits says that the guest
// gets it at its next start.
func (c *Client) GiveCard(ctx context.Context, d GraphicsCard, vmid, part string) (waits bool, err error) {
	body := map[string]any{"action": "attach", "deviceKey": d.Key, "vmid": vmid}
	if part != "" {
		body["profile"] = part
	}
	a, err := Send[data[struct{ Pending bool }]](ctx, c, http.MethodPost, cardActions, body)
	return a.Data.Pending, cardRefusal(err)
}

// TakeCard takes a card away from a guest. waits says that the guest keeps it
// until it stops.
func (c *Client) TakeCard(ctx context.Context, d GraphicsCard, g CardGuest) (waits bool, err error) {
	a, err := Send[data[struct{ Pending bool }]](ctx, c, http.MethodPost, cardActions, map[string]any{"action": "release", "connId": d.Cluster, "node": d.Node, "vmid": g.VMID, "hostpci": g.Slot})
	return a.Data.Pending, cardRefusal(err)
}

var cardProblems = map[string]string{
	"already_attached": "This guest has the card already.", "vm_not_on_node": "The guest is not on the node of the card.", "vm_is_template": "A template cannot have a graphics card.",
	"no_free_slot": "The guest has 16 devices already, which is the most.", "device_ids_unknown": "Proxmox does not know the card well enough. Make a resource mapping for it there.",
	"mapping_failed": "Proxmox refused to make a resource mapping for the card.", "pve_refused": "Proxmox refused the change.", "pve_unreachable": "The cluster does not answer.",
	"device_not_found": "The card is gone.", "allocation_not_found": "The guest no longer has the card.", "gpu_check_unavailable": "The server cannot tell now how many cards this virtual datacenter may still use. Try again soon.",
	"profile_required": "Choose which part of the card it gets.", "profile_unavailable": "This part no longer fits on the card.", "not_vgpu_capable": "This card is not handed out in parts.", "not_found": "Only the provider sees the graphics cards.",
}

// cardRefusal words the codes that the routes of graphics cards answer with.
func cardRefusal(err error) error {
	var no *Error
	if !errors.As(err, &no) {
		return err
	}
	var body struct {
		Error, Command string
		Used, Count    int
	}
	_ = json.Unmarshal(no.Body, &body)
	switch text := cardProblems[body.Error]; {
	case text != "":
		no.Message = text
	case body.Error == "quota_exceeded":
		no.Message = fmt.Sprintf("Its virtual datacenter uses %d of %d such cards already.", body.Used, body.Count)
	case body.Error == "raw_passthrough":
		no.Message = "Only root can take this card away. Run this on the node: " + body.Command
	}
	return err
}

// CardUse is how long a model was used, in hours. Cost is nil while the model
// has no price.
type CardUse struct {
	Model    string   `json:"modelKey"`
	Name     string   `json:"modelName"`
	Running  float64  `json:"runningHours"`
	Reserved float64  `json:"reservedHours"` // while the guest was stopped
	Cost     *float64 `json:"cost"`
}

// CardBill is what the graphics cards cost in a month.
type CardBill struct {
	Month    string `json:"month"`
	Currency string `json:"currency"`
	Owners   []struct {
		Key    string `json:"key"`
		Kind   string `json:"kind"` // vdc, tenant or provider
		Tenant string `json:"tenantName"`
		VDC    string `json:"vdcName"`
		Guests []struct {
			CardUse
			Key   string `json:"key"`
			Guest string `json:"vmName"`
			VMID  int    `json:"vmid"`
		} `json:"vms"`
	} `json:"owners"`
	Unpriced []struct {
		Name string `json:"modelName"`
	} `json:"unpriced"`
	Total struct {
		Cost float64 `json:"cost"`
	} `json:"totals"`
}

const cardBilling = "/api/v1/gpu/billing"

// CardBill reads the bill of a month, as 2026-12.
func (c *Client) CardBill(ctx context.Context, month string) (CardBill, error) {
	return read[CardBill](ctx, c, cardBilling+"?month="+url.QueryEscape(month))
}

// CardBillFile is the same as a table for a spreadsheet.
func (c *Client) CardBillFile(ctx context.Context, month string) ([]byte, error) {
	return c.file(ctx, cardBilling+"/export?month="+url.QueryEscape(month))
}

// CardPrice is what a card of a model costs an hour.
type CardPrice struct {
	Model    string  `json:"modelKey"`
	Name     string  `json:"label"`
	Running  float64 `json:"runningHourly"`
	Reserved float64 `json:"reservedHourly"` // while the guest is stopped
}

// CardPrices are the prices, and how the hours are counted.
type CardPrices struct {
	Counting bool        `json:"enabled"`
	Minutes  int         `json:"intervalMinutes"`
	Days     int         `json:"retentionDays"` // the hours are kept
	Currency string      `json:"currency"`
	Prices   []CardPrice `json:"prices"`

	Models []Named `json:"-"` // that there are, by key
}

// CardPrices reads them.
func (c *Client) CardPrices(ctx context.Context) (CardPrices, error) {
	a, err := read[struct {
		Settings CardPrices `json:"settings"`
		Models   []struct {
			Key  string `json:"modelKey"`
			Name string `json:"modelName"`
		} `json:"models"`
	}](ctx, c, cardBilling+"/settings")
	for _, m := range a.Models {
		a.Settings.Models = append(a.Settings.Models, Named{m.Key, m.Name})
	}
	return a.Settings, err
}

// SetCardPrices saves them.
func (c *Client) SetCardPrices(ctx context.Context, p CardPrices) error {
	p.Prices = append([]CardPrice{}, p.Prices...)
	return c.tell(ctx, http.MethodPut, cardBilling+"/settings", p)
}
