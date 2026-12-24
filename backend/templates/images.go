package templates

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// image is an image someone added: an address to download from, or a volume of
// a cluster.
type image struct {
	ID          string          `json:"id" db:"id"`
	Tenant      string          `json:"tenantId" db:"tenant_id"`
	Slug        string          `json:"slug" db:"slug"`
	Name        string          `json:"name" db:"name"`
	Vendor      string          `json:"vendor" db:"vendor"`
	Version     string          `json:"version" db:"version"`
	Arch        string          `json:"arch" db:"arch"`
	Format      string          `json:"format" db:"format"`
	Source      string          `json:"sourceType" db:"source_type"`
	URL         *string         `json:"downloadUrl" db:"download_url"`
	Sums        *string         `json:"checksumUrl" db:"checksum_url"`
	InsecureTLS bool            `json:"insecureTls" db:"insecure_tls"`
	Volume      *string         `json:"volumeId" db:"volume_id"`
	Connection  *string         `json:"sourceConnectionId" db:"source_connection_id"`
	Node        *string         `json:"sourceNode" db:"source_node"`
	Copies      json.RawMessage `json:"extraLocations" db:"extra_locations"`
	DiskSize    string          `json:"defaultDiskSize" db:"default_disk_size"`
	MinMemory   int             `json:"minMemory" db:"min_memory"`
	Memory      int             `json:"recommendedMemory" db:"recommended_memory"`
	MinCores    int             `json:"minCores" db:"min_cores"`
	Cores       int             `json:"recommendedCores" db:"recommended_cores"`
	OSType      string          `json:"ostype" db:"ostype"`
	Tags        *string         `json:"tags" db:"tags"`
	Shared      bool            `json:"isShared" db:"is_shared"`
	CreatedBy   *string         `json:"createdBy" db:"created_by"`
	changed
}

const imageColumns = `t.id, t.tenant_id, t.slug, t.name, t.vendor, t.version, t.arch, t.format, t.source_type, t.download_url, t.checksum_url, t.insecure_tls, t.volume_id, t.source_connection_id, t.source_node, t.extra_locations,
	t.default_disk_size, t.min_memory, t.recommended_memory, t.min_cores, t.recommended_cores, t.ostype, t.tags, t.is_shared, t.created_by, t.created_at, t.updated_at`

var (
	imageMissing = api.Refuse(http.StatusNotFound, "Not found")
	urlRefused   = api.Refuse(http.StatusForbidden, "Images from a URL are not available to a vDC tenant: upload the image to a storage and declare it as a volume")
)

func findImages(c *api.Call, condition string, args ...any) ([]image, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT `+imageColumns+` FROM custom_images t WHERE `+condition, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[image])
}

type shownImage struct {
	image
	Grants *grants `json:"grants,omitempty"`
}

func showImages(c *api.Call, found []image) ([]shownImage, error) {
	all := make([]string, len(found))
	for i, m := range found {
		all[i] = m.ID
	}
	var given map[string]*grants
	if isProvider(c) {
		var err error
		if given, err = loadGrants(c, "image_id", all); err != nil {
			return nil, err
		}
	}
	out := make([]shownImage, len(found))
	for i, m := range found {
		out[i] = shownImage{m, given[m.ID]}
	}
	return out, nil
}

func listImages(c *api.Call) error {
	if err := enter(c, mayView); err != nil {
		return err
	}
	found, err := findImages(c, `t.tenant_id = $1 ORDER BY t.created_at DESC`, c.Caller.Tenant)
	if err != nil {
		return err
	}
	shown, err := showImages(c, found)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{shown})
}

func ownImage(c *api.Call) (image, error) {
	found, err := findImages(c, `t.id = $1 AND t.tenant_id = $2`, c.Param("id"), c.Caller.Tenant)
	if err != nil {
		return image{}, err
	}
	if len(found) == 0 {
		return image{}, imageMissing
	}
	return found[0], nil
}

func readImage(c *api.Call) error {
	if err := enter(c, mayView); err != nil {
		return err
	}
	m, err := ownImage(c)
	if err != nil {
		return err
	}
	shown, err := showImages(c, []image{m})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{shown[0]})
}

var notInSlug = regexp.MustCompile(`[^a-z0-9]+`)

// slugOf makes the name of an image fit for a file name.
func slugOf(name string) string {
	slug := notInSlug.ReplaceAllString(strings.ToLower(name), "-")
	slug = strings.TrimSuffix(strings.TrimPrefix(slug, "-"), "-")
	return slug[:min(len(slug), 60)]
}

// refuseURL refuses an address from a tenant with virtual datacenters: the node
// that downloads it can reach the network of the provider.
func refuseURL(c *api.Call) error {
	infra, err := c.Infra()
	if err == nil && infra.Kind == tenant.IaaS {
		err = urlRefused
	}
	return err
}

// decodeInto puts checked JSON in v.
func decodeInto(body map[string]any, v any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

func addImage(c *api.Call) error {
	if err := enter(c, mayCreate); err != nil {
		return err
	}
	body, err := check(c, newImageForm)
	if err != nil {
		return err
	}
	var (
		m  image
		to struct {
			Tenants []string `json:"grantTenantIds"`
		}
	)
	if err := errors.Join(decodeInto(body, &m), decodeInto(body, &to)); err != nil {
		return err
	}
	if m.Source == "url" {
		if err := refuseURL(c); err != nil {
			return err
		}
		m.Connection, m.Node, m.Copies = nil, nil, json.RawMessage("[]")
	} else {
		m.InsecureTLS = false
		if _, err := checkVolume(c, m, nil, false); err != nil {
			return err
		}
		if err := checkCopies(c, m); err != nil {
			return err
		}
	}
	for _, text := range []**string{&m.URL, &m.Sums, &m.Volume, &m.Tags} {
		if *text != nil && **text == "" {
			*text = nil
		}
	}
	m.Shared = m.Shared && isProvider(c)
	base := "custom-"
	if !m.Shared {
		slug, _, err := c.Tenants.Slugs(c.Context(), c.Caller.Tenant)
		if err != nil {
			return err
		}
		base = tenant.UploadPrefix(c.Caller.Tenant, slug)
	}
	if slug := slugOf(m.Name); slug != "" {
		base += slug
	} else {
		base += "custom-image"
	}
	m.ID, m.Slug = ids.CUID(), base
	err = c.Tx(func(tx pgx.Tx) error {
		for n := 1; ; n++ {
			rows, err := tx.Query(c.Context(), `INSERT INTO custom_images AS t (id, tenant_id, slug, name, vendor, version, arch, format, source_type, download_url, checksum_url, insecure_tls, volume_id, source_connection_id, source_node, extra_locations,
					default_disk_size, min_memory, recommended_memory, min_cores, recommended_cores, ostype, tags, is_shared, created_by, created_at, updated_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $26)
				ON CONFLICT (tenant_id, slug) DO NOTHING RETURNING `+imageColumns,
				m.ID, c.Caller.Tenant, m.Slug, m.Name, m.Vendor, m.Version, m.Arch, m.Format, m.Source, m.URL, m.Sums, m.InsecureTLS, m.Volume, m.Connection, m.Node, m.Copies,
				m.DiskSize, m.MinMemory, m.Memory, m.MinCores, m.Cores, m.OSType, m.Tags, m.Shared, userID(c), now())
			if err != nil {
				return err
			}
			added, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[image])
			if errors.Is(err, pgx.ErrNoRows) { // the name is taken
				m.Slug = fmt.Sprintf("%s-%d", base, n)
				continue
			}
			if err != nil {
				return err
			}
			m = added
			break
		}
		if to.Tenants == nil || !isProvider(c) {
			return nil
		}
		return replaceGrants(c.Context(), tx, "image_id", m.ID, to.Tenants, userID(c))
	})
	if err != nil {
		return err
	}
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "create", Category: "templates", ResourceType: "custom_image", ResourceID: m.ID, ResourceName: m.Name,
		Details: map[string]any{"slug": m.Slug, "sourceType": m.Source}}); err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, data{m})
}

// imageFields are the columns a change can set.
var imageFields = map[string]string{
	"name": "name", "vendor": "vendor", "version": "version", "arch": "arch", "format": "format", "sourceType": "source_type", "downloadUrl": "download_url", "checksumUrl": "checksum_url",
	"insecureTls": "insecure_tls", "volumeId": "volume_id", "sourceConnectionId": "source_connection_id", "sourceNode": "source_node", "extraLocations": "extra_locations", "defaultDiskSize": "default_disk_size",
	"minMemory": "min_memory", "recommendedMemory": "recommended_memory", "minCores": "min_cores", "recommendedCores": "recommended_cores", "ostype": "ostype", "tags": "tags", "isShared": "is_shared",
}

func changeImage(c *api.Call) error {
	if err := enter(c, mayCreate); err != nil {
		return err
	}
	m, err := ownImage(c)
	if err != nil {
		return err
	}
	body, err := check(c, changedImageForm)
	if err != nil {
		return err
	}
	if err := decodeInto(body, &m); err != nil {
		return err
	}
	touched := func(names ...string) bool {
		return slices.ContainsFunc(names, func(name string) bool { _, ok := body[name]; return ok })
	}
	switch {
	case m.Source != "volume":
		if touched("sourceType", "downloadUrl", "insecureTls") {
			if err := refuseURL(c); err != nil {
				return err
			}
		}
		body["sourceConnectionId"], body["sourceNode"], body["volumeId"], body["extraLocations"] = nil, nil, nil, []any{}
	// Another name must not need the cluster to answer. The source was checked
	// when it was set, and is again for each deployment.
	case touched("sourceType", "volumeId", "sourceConnectionId", "sourceNode", "format", "extraLocations"):
		if _, err := checkVolume(c, m, nil, false); err != nil {
			return err
		}
		if err := checkCopies(c, m); err != nil {
			return err
		}
	}
	var to struct {
		Tenants []string `json:"grantTenantIds"`
	}
	if err := decodeInto(body, &to); err != nil {
		return err
	}
	delete(body, "grantTenantIds")
	if !isProvider(c) {
		delete(body, "isShared")
		to.Tenants = nil
	}
	set, args := "updated_at = $3", []any{m.ID, c.Caller.Tenant, now()}
	for name, value := range body {
		switch v := value.(type) {
		case float64:
			value = int(v)
		case []any:
			raw, err := json.Marshal(v)
			if err != nil {
				return err
			}
			value = json.RawMessage(raw)
		}
		args = append(args, value)
		set += fmt.Sprintf(", %s = $%d", imageFields[name], len(args))
	}
	err = c.Tx(func(tx pgx.Tx) error {
		rows, err := tx.Query(c.Context(), `UPDATE custom_images t SET `+set+` WHERE id = $1 AND tenant_id = $2 RETURNING `+imageColumns, args...)
		if err != nil {
			return err
		}
		if m, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[image]); err != nil || to.Tenants == nil {
			return err
		}
		return replaceGrants(c.Context(), tx, "image_id", m.ID, to.Tenants, nil)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return imageMissing
	}
	if err != nil {
		return err
	}
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "update", Category: "templates", ResourceType: "custom_image", ResourceID: m.ID, ResourceName: m.Name, Details: map[string]any{"slug": m.Slug}}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{m})
}

func removeImage(c *api.Call) error {
	if err := enter(c, mayCreate); err != nil {
		return err
	}
	var id, name, slug string
	err := c.DB.QueryRow(c.Context(), `DELETE FROM custom_images WHERE id = $1 AND tenant_id = $2 RETURNING id, name, slug`, c.Param("id"), c.Caller.Tenant).Scan(&id, &name, &slug)
	if errors.Is(err, pgx.ErrNoRows) {
		return imageMissing
	}
	if err != nil {
		return err
	}
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "delete", Category: "templates", ResourceType: "custom_image", ResourceID: id, ResourceName: name, Details: map[string]any{"slug": slug}}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{map[string]bool{"ok": true}})
}

// foundImage is an image a tenant may deploy.
type foundImage struct {
	image
	// Granted marks an image of the provider that was given to this tenant or
	// one of its vDCs, not to everyone.
	Granted bool
}

// findImage returns the image a tenant means by a name, or nil. Its own goes
// before one of the provider. vdc is the vDC whose grants count, "" for all.
func findImage(c *api.Call, vdc, slug string) (*foundImage, error) {
	found, err := findImages(c, visible("image_id")+` AND t.slug = $3 ORDER BY t.tenant_id = $1 DESC LIMIT 1`, c.Caller.Tenant, vdc, slug)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	m := found[0]
	return &foundImage{m, m.Tenant == authz.DefaultTenant && !isProvider(c) && !m.Shared}, nil
}
