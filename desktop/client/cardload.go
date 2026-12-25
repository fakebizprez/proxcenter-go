package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// CardLoad is how busy a card is, as its node or a guest that has it says. nil
// is what the driver does not know.
type CardLoad struct {
	Card        string    `json:"card"` // GraphicsCard.Key
	VMID        int       `json:"vmid"` // 0 when the node was asked
	At          time.Time `json:"at"`
	Load        *float64  `json:"load"` // from 0 to 1
	Memory      *float64  `json:"memory"`
	MemorySize  *float64  `json:"memorySize"`
	Temperature *float64  `json:"temperature"`
	Power       *float64  `json:"power"` // in watts
	PowerLimit  *float64  `json:"powerLimit"`
}

const cardLoad = "/api/v1/gpu/load"

// CardLoads reads the last numbers of each card that is read.
func (c *Client) CardLoads(ctx context.Context) ([]CardLoad, error) {
	return read[[]CardLoad](ctx, c, cardLoad)
}

// CardMoment is a point of the past of a card. Memory is a share.
type CardMoment struct {
	At          time.Time `json:"at"`
	Load        *float64  `json:"load"`
	Memory      *float64  `json:"memory"`
	Temperature *float64  `json:"temperature"` // the highest
}

// CardPast reads the last 1, 24, 168 or 720 hours of a card.
func (c *Client) CardPast(ctx context.Context, card string, vmid, hours int) ([]CardMoment, error) {
	return read[[]CardMoment](ctx, c, cardLoad+"/history?"+url.Values{"card": {card}, "vmid": {fmt.Sprint(vmid)}, "hours": {fmt.Sprint(hours)}}.Encode())
}

// CardPlace is a node or guest with cards, and whether they are read there.
type CardPlace struct {
	ClusterID string     `json:"connection"`
	Cluster   string     `json:"cluster"`
	Kind      string     `json:"kind"` // node or guest
	Name      string     `json:"name"`
	Title     string     `json:"title"`
	On        bool       `json:"on"`
	At        *time.Time `json:"at"`
	Problem   string     `json:"problem"`
}

// CardPlaces lists them.
func (c *Client) CardPlaces(ctx context.Context) ([]CardPlace, error) {
	return read[[]CardPlace](ctx, c, cardLoad+"/places")
}

// ReadCards has the cards of a place read from now on, or not any more. problem
// is why the first reading failed.
func (c *Client) ReadCards(ctx context.Context, p CardPlace, on bool) (problem string, err error) {
	a, err := Send[struct{ Problem string }](ctx, c, http.MethodPut, cardLoad+"/places", map[string]any{"connection": p.ClusterID, "kind": p.Kind, "name": p.Name, "on": on})
	return a.Problem, cardRefusal(err)
}
