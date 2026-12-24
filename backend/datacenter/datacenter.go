// Package datacenter keeps the provider's sites and what energy costs there,
// and shows an IaaS tenant which sites host its virtual datacenters.
package datacenter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const path = "/api/v1/admin/datacenters"
	added := &audit.Route{Category: "connections", ResourceType: "datacenter"}
	one := &audit.Route{Category: "connections", ResourceType: "datacenter", ResourceParam: "id"}
	k.Path(path, map[string]api.Route{
		"GET":  {Do: admin(list)},
		"POST": {Do: admin(add), Audit: added},
	})
	k.Path(path+"/{id}", map[string]api.Route{
		"GET":    {Do: admin(read)},
		"PUT":    {Do: admin(change), Audit: one},
		"DELETE": {Do: admin(remove), Audit: one},
	})
	k.Path(path+"/{id}/assignments", map[string]api.Route{
		"GET": {Do: admin(assignments)},
		"PUT": {Do: admin(assign), Audit: one},
	})
	k.Path("/api/v1/admin/green-assignments", map[string]api.Route{"GET": {Do: admin(allAssignments)}})
	k.Path("/api/v1/vdcs/{id}/datacenters", map[string]api.Route{"GET": {Do: ofVDC}})
	k.Path("/api/v1/vdcs/{id}/green", map[string]api.Route{"GET": {Do: green}})
}

// admin lets only administrators of the provider through.
func admin(do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.ProviderAdmin("admin.settings"); err != nil {
			return err
		}
		return do(c)
	}
}

// Datacenter is a site, in the form the API shows.
type Datacenter struct {
	ID               string   `json:"id"`
	Tenant           string   `json:"tenantId"`
	Name             string   `json:"name"`
	LocationLabel    *string  `json:"locationLabel"`
	Country          *string  `json:"country"`
	Latitude         *float64 `json:"latitude"`
	Longitude        *float64 `json:"longitude"`
	PUE              float64  `json:"pue"`
	ElectricityPrice float64  `json:"electricityPrice"`
	Currency         string   `json:"currency"`
	CO2Factor        float64  `json:"co2Factor"`
	CO2CountryPreset *string  `json:"co2CountryPreset"`
	TDPPerCoreW      float64  `json:"tdpPerCoreW"`
	WattsPerGBRAM    float64  `json:"wattsPerGbRam"`
	OverheadPerNodeW float64  `json:"overheadPerNodeW"`
	Comment          *string  `json:"comment"`
	IsDefault        bool     `json:"isDefault"`
	Created          web.Time `json:"createdAt"`
	Updated          web.Time `json:"updatedAt"`
	// Only the list has these.
	Clusters *int `json:"clusterCount,omitempty"`
	Nodes    *int `json:"nodeCount,omitempty"`
}

const columns = `d.id, d.tenant_id, d.name, d.location_label, d.country, d.latitude, d.longitude, d.pue, d.electricity_price, d.currency, d.co2_factor,
	d.co2_country_preset, d.tdp_per_core_w, d.watts_per_gb_ram, d.overhead_per_node_w, d.comment, d.is_default, d.created_at, d.updated_at`

func (d *Datacenter) fields() []any {
	return []any{&d.ID, &d.Tenant, &d.Name, &d.LocationLabel, &d.Country, &d.Latitude, &d.Longitude, &d.PUE, &d.ElectricityPrice, &d.Currency, &d.CO2Factor,
		&d.CO2CountryPreset, &d.TDPPerCoreW, &d.WattsPerGBRAM, &d.OverheadPerNodeW, &d.Comment, &d.IsDefault, &d.Created, &d.Updated}
}

// find returns the first datacenter that matches, or nil.
func find(ctx context.Context, db authz.Querier, where string, args ...any) (*Datacenter, error) {
	var d Datacenter
	err := db.QueryRow(ctx, `SELECT `+columns+` FROM datacenters d WHERE `+where, args...).Scan(d.fields()...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read a datacenter: %w", err)
	}
	return &d, nil
}

func byID(ctx context.Context, db authz.Querier, id string) (*Datacenter, error) {
	return find(ctx, db, `d.id = $1`, id)
}

type data struct {
	Data any `json:"data"`
}

func list(c *api.Call) error {
	if _, err := ensureDefault(c); err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT `+columns+`,
			(SELECT count(*) FROM connection_green_config WHERE datacenter_id = d.id), (SELECT count(*) FROM node_green_config WHERE datacenter_id = d.id)
		FROM datacenters d WHERE d.tenant_id = $1 ORDER BY d.is_default DESC, d.name`, authz.DefaultTenant)
	if err != nil {
		return err
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Datacenter, error) {
		var d Datacenter
		err := row.Scan(append(d.fields(), &d.Clusters, &d.Nodes)...)
		return d, err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{found})
}

func read(c *api.Call) error {
	d, err := existing(c)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{d})
}

func existing(c *api.Call) (*Datacenter, error) {
	d, err := byID(c.Context(), c.DB, c.Param("id"))
	if err == nil && d == nil {
		err = api.Refuse(http.StatusNotFound, "Not found")
	}
	return d, err
}

// now is the current time in the form the database keeps.
func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// insert adds a datacenter, and takes the place of the default when asked.
func insert(ctx context.Context, tx pgx.Tx, d Datacenter) error {
	if d.IsDefault {
		if err := demote(ctx, tx, d.Tenant); err != nil {
			return err
		}
	}
	at := now()
	_, err := tx.Exec(ctx, `INSERT INTO datacenters (id, tenant_id, name, location_label, country, latitude, longitude, pue, electricity_price, currency, co2_factor,
			co2_country_preset, tdp_per_core_w, watts_per_gb_ram, overhead_per_node_w, comment, is_default, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $18)`,
		d.ID, d.Tenant, d.Name, d.LocationLabel, d.Country, d.Latitude, d.Longitude, d.PUE, d.ElectricityPrice, d.Currency, d.CO2Factor,
		d.CO2CountryPreset, d.TDPPerCoreW, d.WattsPerGBRAM, d.OverheadPerNodeW, d.Comment, d.IsDefault, at)
	if err != nil {
		return fmt.Errorf("add a datacenter: %w", err)
	}
	return nil
}

func demote(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, err := tx.Exec(ctx, `UPDATE datacenters SET is_default = false WHERE tenant_id = $1 AND is_default`, tenant)
	return err
}

// create is insert in its own transaction, and returns what was stored.
func create(c *api.Call, d Datacenter) (*Datacenter, error) {
	d.ID, d.Tenant = ids.UUID(), authz.DefaultTenant
	if err := c.Tx(func(tx pgx.Tx) error { return insert(c.Context(), tx, d) }); err != nil {
		return nil, err
	}
	return byID(c.Context(), c.DB, d.ID)
}

// defaults has the numbers of a datacenter nobody described.
func defaults() Datacenter {
	return Datacenter{PUE: 1.4, ElectricityPrice: 0.18, Currency: "EUR", CO2Factor: 0.052, TDPPerCoreW: 10, WattsPerGBRAM: 0.375, OverheadPerNodeW: 50}
}

// numbers replaces each target whose value is a number and keeps the others.
func numbers(from loose.Object, to map[string]*float64) {
	for key, target := range to {
		if n, ok := from[key].(float64); ok {
			*target = n
		}
	}
}

// Default returns the default datacenter of the provider, which it makes the
// first time.
func Default(c *api.Call) (*Datacenter, error) { return ensureDefault(c) }

// ensureDefault returns the default datacenter. The first time it makes one,
// from the energy settings an old install may still have.
func ensureDefault(c *api.Call) (*Datacenter, error) {
	d, err := find(c.Context(), c.DB, `d.tenant_id = $1 AND d.is_default LIMIT 1`, authz.DefaultTenant)
	if err != nil || d != nil {
		return d, err
	}
	made := defaults()
	made.Name, made.IsDefault = "Default", true
	var raw []byte
	err = c.DB.QueryRow(c.Context(), `SELECT value FROM settings WHERE key = 'green' AND tenant_id = $1`, authz.DefaultTenant).Scan(&raw)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("read the old energy settings: %w", err)
	}
	var old loose.Object
	if len(raw) > 0 && json.Unmarshal(raw, &old) == nil {
		numbers(old, map[string]*float64{"pue": &made.PUE, "electricityPrice": &made.ElectricityPrice, "co2Factor": &made.CO2Factor})
		if s, ok := old["currency"].(string); ok {
			made.Currency = s
		}
		if s, ok := old["co2Country"].(string); ok {
			made.CO2CountryPreset = &s
		}
		specs, _ := old["serverSpecs"].(map[string]any)
		numbers(specs, map[string]*float64{"tdpPerCore": &made.TDPPerCoreW, "wattsPerGbRam": &made.WattsPerGBRAM, "overheadPerServer": &made.OverheadPerNodeW})
	}
	return create(c, made)
}

const wrongType = "A field has a value of the wrong type"

// texts and floats fill optional fields. They return false when a value has
// another type.
func texts(body loose.Object, to map[string]**string) bool {
	ok := true
	for key, target := range to {
		s, is := body.Text(key)
		*target, ok = s, ok && is
	}
	return ok
}

func floats(body loose.Object, to map[string]**float64) bool {
	ok := true
	for key, target := range to {
		n, is := body.Number(key)
		*target, ok = n, ok && is
	}
	return ok
}

func add(c *api.Call) error {
	body, err := loose.ReadOr(c.R.Body)
	if err != nil {
		return api.Refuse(http.StatusInternalServerError, "The request body is not a JSON object")
	}
	if body.String("name") == "" {
		return api.Refuse(http.StatusBadRequest, "Missing name")
	}
	d := defaults()
	d.Name, d.IsDefault = body.String("name"), loose.Truthy(body["isDefault"])
	if !texts(body, map[string]**string{"locationLabel": &d.LocationLabel, "country": &d.Country, "co2CountryPreset": &d.CO2CountryPreset, "comment": &d.Comment}) ||
		!floats(body, map[string]**float64{"latitude": &d.Latitude, "longitude": &d.Longitude}) {
		return api.Refuse(http.StatusInternalServerError, wrongType)
	}
	numbers(body, map[string]*float64{"pue": &d.PUE, "electricityPrice": &d.ElectricityPrice, "co2Factor": &d.CO2Factor,
		"tdpPerCoreW": &d.TDPPerCoreW, "wattsPerGbRam": &d.WattsPerGBRAM, "overheadPerNodeW": &d.OverheadPerNodeW})
	if s, ok := body["currency"].(string); ok {
		d.Currency = s
	}
	made, err := create(c, d)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{made})
}

// update puts the fields of a request into d, and returns false when one has
// the wrong type. Only a comment can be emptied: null in the other optional
// fields leaves them alone, as in Node.
func (d *Datacenter) update(body loose.Object) bool {
	ok := true
	for key, target := range map[string]*string{"name": &d.Name, "currency": &d.Currency} {
		if s, is := body[key].(string); is {
			*target = s
		} else if body.Has(key) {
			ok = false
		}
	}
	for key, target := range map[string]*float64{"pue": &d.PUE, "electricityPrice": &d.ElectricityPrice, "co2Factor": &d.CO2Factor} {
		if n, is := body[key].(float64); is {
			*target = n
		} else if body.Has(key) {
			ok = false
		}
	}
	for key, target := range map[string]**string{"locationLabel": &d.LocationLabel, "country": &d.Country, "co2CountryPreset": &d.CO2CountryPreset, "comment": &d.Comment} {
		s, is := body.Text(key)
		if s != nil || is && key == "comment" && body.Has(key) {
			*target = s
		}
		ok = ok && is
	}
	for key, target := range map[string]**float64{"latitude": &d.Latitude, "longitude": &d.Longitude} {
		n, is := body.Number(key)
		if n != nil {
			*target = n
		}
		ok = ok && is
	}
	numbers(body, map[string]*float64{"tdpPerCoreW": &d.TDPPerCoreW, "wattsPerGbRam": &d.WattsPerGBRAM, "overheadPerNodeW": &d.OverheadPerNodeW})
	return ok
}

func change(c *api.Call) error {
	body, err := loose.ReadOr(c.R.Body)
	if err != nil {
		return api.Refuse(http.StatusBadRequest, "The request body is not a JSON object")
	}
	id := c.Param("id")
	err = c.Tx(func(tx pgx.Tx) error {
		d, err := find(c.Context(), tx, `d.id = $1 FOR UPDATE`, id)
		if err != nil {
			return err
		}
		if d == nil {
			return api.Refuse(http.StatusNotFound, "Datacenter not found: "+id)
		}
		if !d.update(body) {
			return api.Refuse(http.StatusBadRequest, wrongType)
		}
		if to, ok := body["isDefault"].(bool); ok && to != d.IsDefault {
			if to {
				if err := demote(c.Context(), tx, d.Tenant); err != nil {
					return err
				}
			} else {
				var others int
				if err := tx.QueryRow(c.Context(), `SELECT count(*) FROM datacenters WHERE tenant_id = $1 AND is_default AND id <> $2`, d.Tenant, id).Scan(&others); err != nil {
					return err
				}
				if others == 0 {
					return api.Refuse(http.StatusBadRequest, "Cannot demote the only default datacenter; promote another first.")
				}
			}
			d.IsDefault = to
		}
		_, err = tx.Exec(c.Context(), `UPDATE datacenters SET name = $2, location_label = $3, country = $4, latitude = $5, longitude = $6, pue = $7, electricity_price = $8,
				currency = $9, co2_factor = $10, co2_country_preset = $11, tdp_per_core_w = $12, watts_per_gb_ram = $13, overhead_per_node_w = $14, comment = $15,
				is_default = $16, updated_at = $17 WHERE id = $1`,
			id, d.Name, d.LocationLabel, d.Country, d.Latitude, d.Longitude, d.PUE, d.ElectricityPrice, d.Currency, d.CO2Factor, d.CO2CountryPreset,
			d.TDPPerCoreW, d.WattsPerGBRAM, d.OverheadPerNodeW, d.Comment, d.IsDefault, now())
		return err
	})
	if err != nil {
		return err
	}
	d, err := existing(c)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{d})
}

func remove(c *api.Call) error {
	id := c.Param("id")
	err := c.Tx(func(tx pgx.Tx) error {
		d, err := find(c.Context(), tx, `d.id = $1 FOR UPDATE`, id)
		if err != nil || d == nil {
			return err // one that is gone already is no error
		}
		var used, others int
		if err := tx.QueryRow(c.Context(), `SELECT (SELECT count(*) FROM connection_green_config WHERE datacenter_id = $1) + (SELECT count(*) FROM node_green_config WHERE datacenter_id = $1),
			(SELECT count(*) FROM datacenters WHERE tenant_id = $2 AND id <> $1)`, id, d.Tenant).Scan(&used, &others); err != nil {
			return err
		}
		if used > 0 {
			return api.Refuse(http.StatusConflict, fmt.Sprintf("Datacenter is referenced by %d cluster/node config(s); reassign them first.", used))
		}
		if d.IsDefault && others > 0 {
			return api.Refuse(http.StatusConflict, "Cannot delete the default datacenter while others exist; promote another first.")
		}
		_, err = tx.Exec(c.Context(), `DELETE FROM datacenters WHERE id = $1`, id)
		return err
	})
	if err != nil {
		return err
	}
	c.W.WriteHeader(http.StatusNoContent)
	return nil
}
