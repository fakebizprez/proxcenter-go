package balancers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/showback"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// This file says in words what an order or a change would do, for a person who is asked
// before it. An order goes into the query of a GET. Nothing is changed, and what would be
// refused is refused here too.

// orderAhead is what an order comes to.
type orderAhead struct {
	Network string   `json:"network"`
	Address string   `json:"publicAddress"`
	Opens   []string `json:"opens"`
	Costs   string   `json:"costs,omitempty"`
}

// changeAhead is what is open before and after a change. A list alone does not show what it
// leaves out.
type changeAhead struct {
	Before []string `json:"before"`
	After  []string `json:"after"`
}

// lists reads the listeners of a query.
func lists(q url.Values) (all []port, err error) {
	return all, understand(json.NewDecoder(strings.NewReader(q.Get("listeners"))), &all)
}

// lookAtOrder is for a GET of the list with an order in its query, or nil without one.
func lookAtOrder(c *api.Call, home vdc.Place) (*orderAhead, error) {
	q := c.R.URL.Query()
	if !q.Has("networkId") {
		return nil, nil
	}
	if _, err := vdc.May(c, manage, home.ID); err != nil {
		return nil, err
	}
	machines, err := strconv.Atoi(q.Get("machines"))
	if err != nil {
		return nil, wrong("machines", "A load balancer has one machine or two")
	}
	in := order{Name: q.Get("name"), Note: q.Get("note"), Network: q.Get("networkId"), Pool: q.Get("publicPool"), Address: q.Get("publicAddressId"), Machines: machines, Size: q.Get("size")}
	if in.Listeners, err = lists(q); err != nil {
		return nil, err
	}
	ctx := c.Context()
	f, listeners, nodes, err := in.check(c, home)
	if err != nil {
		return nil, err
	}
	if err := in.try(c, home, f, listeners, nodes); err != nil {
		return nil, err
	}
	out := &orderAhead{Network: fmt.Sprintf("%s (%s)", f.Name, f.Range)}
	if out.Address, err = publicips.InWords(ctx, c.DB, publicips.Wish{VDC: home.ID, ID: in.Address, Pool: in.Pool}); err != nil {
		return nil, err
	}
	if out.Opens, err = inWords(c, home, listeners); err != nil {
		return nil, err
	}
	out.Costs, err = costsOf(ctx, c.DB, home.ID, in)
	return out, err
}

// try stores an order and takes all of it back, so that it is refused for whatever the order
// itself would be: the limit, the name, or somebody who has the address.
func (in *order) try(c *api.Call, home vdc.Place, f *field, listeners []listener, nodes []string) error {
	fine := errors.New("only tried")
	// The rows for the audit log go too, so nobody hears of them, such as syslog.
	ctx := new(audit.Log).With(c.Context())
	err := pgx.BeginFunc(ctx, c.DB, func(tx pgx.Tx) error {
		b := in.balancer(home, f, listeners)
		if _, err := b.order(ctx, tx, home, f, nodes, *in, c.Caller.UserID); err != nil {
			return err
		}
		return fine
	})
	if errors.Is(err, fine) {
		return nil
	}
	return err
}

// lookAtChange is lookAtOrder for a change of the listeners of a balancer.
func lookAtChange(c *api.Call, home vdc.Place, b *balancer) (*changeAhead, error) {
	q := c.R.URL.Query()
	if !q.Has("listeners") {
		return nil, nil
	}
	if _, err := vdc.May(c, manage, home.ID); err != nil {
		return nil, err
	}
	if err := awake(c.Context(), c.DB, home.Connection); err != nil {
		return nil, err
	}
	if err := b.stands(); err != nil {
		return nil, err
	}
	asked, err := lists(q)
	if err != nil {
		return nil, err
	}
	f, err := fieldOf(c.Context(), c.Kit, home.ID, b.Network)
	if err != nil {
		return nil, err
	}
	listeners, err := wished(c, f, b.Listeners, asked)
	if err != nil {
		return nil, err
	}
	out := &changeAhead{}
	if out.Before, err = inWords(c, home, b.Listeners); err != nil {
		return nil, err
	}
	out.After, err = inWords(c, home, listeners)
	return out, err
}

// inWords says what listeners open, to whom, and where it goes. A guest that the caller does
// not see has only its number.
func inWords(c *api.Call, home vdc.Place, all []listener) ([]string, error) {
	want := certificatesIn(all)
	rows, err := c.DB.Query(c.Context(), `SELECT id, name, names FROM balancer_certificates WHERE vdc_id = $1 AND id = ANY($2)`, home.ID, want)
	if err != nil {
		return nil, fmt.Errorf("read the names of certificates: %w", err)
	}
	certificates := map[string]string{}
	var id, name string
	var hosts []string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name, &hosts}, func() error {
		certificates[id] = fmt.Sprintf("“%s” for %s", name, strings.Join(hosts, ", "))
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read the names of certificates: %w", err)
	}
	if len(certificates) < len(want) {
		return nil, errCertificateOfNobody
	}
	names := namesFor(c, home, []balancer{{Listeners: all}})
	out := []string{}
	for _, l := range all {
		out = append(out, l.words(names, certificates))
	}
	if len(out) == 0 {
		out = append(out, "nothing")
	}
	return out, nil
}

func (l *listener) words(names map[int]string, certificates map[string]string) string {
	from := []string{}
	for _, s := range l.Sources {
		if s == netip.PrefixFrom(netip.IPv4Unspecified(), 0) {
			from = []string{"everybody"}
			break
		}
		from = append(from, s.String())
	}
	out := fmt.Sprintf("port %d (%s) for %s", l.Port, l.Protocol, strings.Join(from, ", "))
	var to []string
	for _, t := range l.Targets {
		who := t.Address.String()
		if t.VMID != 0 {
			if who = "machine " + strconv.Itoa(t.VMID); names[t.VMID] != "" {
				who = fmt.Sprintf("%s (%d)", names[t.VMID], t.VMID)
			}
		}
		who += " at port " + strconv.Itoa(t.Port)
		if t.Weight != 1 {
			who += " with the weight " + strconv.Itoa(t.Weight)
		}
		to = append(to, who)
	}
	switch {
	case l.Redirect:
		out += ", which sends them to HTTPS"
	case len(to) == 0:
		out += ", which answers nobody"
	default:
		out += ", to " + strings.Join(to, ", ")
	}
	var with []string
	for _, id := range l.Certificates {
		with = append(with, "the certificate "+certificates[id])
	}
	if l.ProxyProtocol {
		with = append(with, "a PROXY header for the targets")
	}
	if l.Limit > 0 {
		with = append(with, fmt.Sprintf("%d connections at most", l.Limit))
	}
	usual := listener{}
	usual.fill()
	if l.IdleSeconds != usual.IdleSeconds {
		with = append(with, fmt.Sprintf("%d idle seconds", l.IdleSeconds))
	}
	if l.Method != usual.Method {
		with = append(with, "the method "+l.Method)
	}
	if c := l.Check; c != usual.Check {
		check := "a check by a connection"
		if c.Type == asks {
			check = "a check of " + strings.TrimSpace(c.Host+" "+c.Path)
		}
		with = append(with, fmt.Sprintf("%s every %d seconds, down after %d and up after %d", check, c.Every, c.Fall, c.Rise))
	}
	if len(with) > 0 {
		out += "; with " + strings.Join(with, ", ")
	}
	return out
}

// hoursOfMonth is a month as the costs count it.
const hoursOfMonth = 730

// monthly is what a month costs for one unit of a size, and for a public address, when that
// has a price.
type monthly struct {
	Unit     float64  `json:"unit"`
	Address  *float64 `json:"address,omitempty"`
	Currency string   `json:"currency"`
}

// priceFor is what a balancer costs here, or nil when it has no price or the caller sees
// none.
func priceFor(c *api.Call, home vdc.Place) (*monthly, error) {
	no := (*apitoken.Refusal)(nil)
	if _, err := vdc.May(c, "costs.view", home.ID); api.IsRefusal(err) || errors.As(err, &no) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	prices, currency, err := showback.Prices(c.Context(), c.DB, home.ID, meterName, publicips.Meter)
	price, known := prices[meterName]
	if err != nil || !known {
		return nil, err
	}
	out := &monthly{Unit: price * hoursOfMonth, Currency: currency}
	if address, known := prices[publicips.Meter]; known {
		address *= hoursOfMonth
		out.Address = &address
	}
	return out, nil
}

// costsOf says what an order costs in a month, or nothing when it has no price or the tenant
// sees none.
func costsOf(ctx context.Context, db authz.Querier, vdc string, in order) (string, error) {
	prices, currency, err := showback.Prices(ctx, db, vdc, meterName, publicips.Meter)
	price, known := prices[meterName]
	if err != nil || !known {
		return "", err
	}
	size, _ := sizeOf(in.Size)
	out := fmt.Sprintf("%.2f %s for a month of %d hours", price*float64(size.Units*in.Machines)*hoursOfMonth, currency, hoursOfMonth)
	if address, known := prices[publicips.Meter]; known && in.Pool != "" {
		out += fmt.Sprintf(", and %.2f %s for its public address", address*hoursOfMonth, currency)
	}
	return out, nil
}
