package templates

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	s "github.com/fakebizprez/proxcenter-go/backend/settings/schema"
)

// cloudImage is an image of the catalog.
type cloudImage struct {
	Slug      string   `json:"slug"`
	Name      string   `json:"name"`
	Vendor    string   `json:"vendor"`
	Version   string   `json:"version"`
	Arch      string   `json:"arch"`
	Format    string   `json:"format"`
	URL       string   `json:"downloadUrl"`
	Sums      *string  `json:"checksumUrl"`
	DiskSize  string   `json:"defaultDiskSize"`
	MinMemory int      `json:"minMemory"`
	Memory    int      `json:"recommendedMemory"`
	MinCores  int      `json:"minCores"`
	Cores     int      `json:"recommendedCores"`
	OSType    string   `json:"ostype"`
	Tags      []string `json:"tags"`
	Icon      string   `json:"logoIcon"`
	Notes     *string  `json:"notes,omitempty"`
}

type vendor struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Icon string `json:"icon"`
}

// catalog is the document with the images of the known vendors.
type catalog struct {
	Version int          `json:"schemaVersion"`
	Updated string       `json:"updatedAt"`
	Vendors []vendor     `json:"vendors"`
	Images  []cloudImage `json:"images"`
}

//go:embed cloudImages.json
var embeddedJSON []byte

// embedded is the catalog that comes with the program.
var embedded = func() (c catalog) {
	if err := json.Unmarshal(embeddedJSON, &c); err != nil {
		panic(err)
	}
	return c
}()

const (
	remoteKey  = "templates.catalog.remote"
	statusKey  = "templates.catalog.status"
	tlsKey     = "templates.catalog.nodeTlsVerify"
	buildsKey  = "templates.catalog.builds"
	defaultURL = "https://raw.githubusercontent.com/adminsyspro/proxcenter-ui/main/frontend/src/data/cloudImages.json"
)

var catalogForm = func() s.Type {
	form := func(pattern, message string) s.Type {
		return matches(s.String(), regexp.MustCompile(pattern), message)
	}
	text := func(least, most int) s.Type { return s.String().Min(least).Max(most) }
	http := s.String().Max(1000).Pattern("", regexp.MustCompile(`(?i)^https?://\S+$`).MatchString, "must be an http(s) URL")
	return s.Object(
		field("schemaVersion", s.One()),
		field("updatedAt", form(`^\d{4}-\d{2}-\d{2}$`, "must be YYYY-MM-DD")),
		field("vendors", s.List(s.Object(
			field("id", form(`^[a-z0-9][a-z0-9-]*$`, "Invalid string: must match pattern /^[a-z0-9][a-z0-9-]*$/").Max(50)),
			field("name", text(1, 50)), field("icon", text(1, 64)),
		)).Min(1)),
		field("images", s.List(s.Object(
			field("slug", form(`^[a-z0-9][a-z0-9.-]*$`, "slug must be lowercase [a-z0-9.-]").Max(64)),
			field("name", text(1, 120)), field("vendor", text(1, 50)), field("version", s.String().Max(50)), field("arch", text(1, 20)),
			field("format", s.Enum(formats...)),
			field("downloadUrl", http), field("checksumUrl", http.Nullable()),
			field("defaultDiskSize", form(`^\d+G$`, `must be like "20G"`)),
			field("minMemory", s.Int(128, 1048576)), field("recommendedMemory", s.Int(128, 1048576)),
			field("minCores", s.Int(1, 128)), field("recommendedCores", s.Int(1, 128)),
			field("ostype", text(1, 20)), field("tags", s.List(text(1, 40)).Max(20)), field("logoIcon", text(1, 64)),
			field("notes", s.String().Max(500).Optional()),
		)).Min(1)),
	)
}()

// parseCatalog checks a catalog, and says what is wrong first.
func parseCatalog(v any) (catalog, error) {
	var out catalog
	o, ok := v.(map[string]any)
	if !ok {
		return out, fmt.Errorf("catalog payload is not an object")
	}
	if version, ok := o["schemaVersion"].(float64); ok && version > 1 {
		return out, fmt.Errorf("catalog schema version %v requires a newer ProxCenter (supported: 1)", version)
	}
	issues, err := catalogForm.Decode(v, &out)
	if err != nil {
		return out, err
	}
	if len(issues) > 0 {
		first := s.Shorten(issues[:1])[0]
		where := ""
		if first.Path != "" {
			where = " at " + first.Path
		}
		return out, fmt.Errorf("invalid catalog%s: %s", where, first.Message)
	}
	seen := map[string]bool{}
	for i, v := range out.Vendors {
		if seen[v.ID] {
			return out, fmt.Errorf(`invalid catalog at vendors.%d.id: duplicate vendor id "%s"`, i, v.ID)
		}
		seen[v.ID] = true
	}
	slugs := map[string]bool{}
	for i, m := range out.Images {
		if slugs[m.Slug] {
			return out, fmt.Errorf(`invalid catalog at images.%d.slug: duplicate slug "%s"`, i, m.Slug)
		}
		slugs[m.Slug] = true
		if !seen[m.Vendor] {
			return out, fmt.Errorf(`invalid catalog at images.%d.vendor: unknown vendor "%s" on image "%s"`, i, m.Vendor, m.Slug)
		}
	}
	return out, nil
}

// plainURL has only one reading of its host, whatever program parses it. The
// node that downloads the image does not read an address as Go does.
var plainURL = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:\d+)?(/[A-Za-z0-9._~%!$&'()*+,;=:@/-]*)?(\?[A-Za-z0-9._~%!$&'()*+,;=:@/?-]*)?$`)

func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// trustedHosts are the hosts the catalog of the program names. A new one comes
// only with a new version, never with a newer catalog.
var trustedHosts = func() map[string]bool {
	out := map[string]bool{}
	for _, m := range embedded.Images {
		out[hostOf(m.URL)] = true
		if m.Sums != nil {
			out[hostOf(*m.Sums)] = true
		}
	}
	delete(out, "")
	return out
}()

func trustedURL(address string) bool {
	return plainURL.MatchString(address) && trustedHosts[hostOf(address)]
}

func (c catalog) find(slug string) *cloudImage {
	i := slices.IndexFunc(c.Images, func(m cloudImage) bool { return m.Slug == slug })
	if i < 0 {
		return nil
	}
	return &c.Images[i]
}

// restrict keeps the images that stay on trusted hosts and have checksums. The
// image of the program takes the place of one that does not.
func (c catalog) restrict() (out catalog, rejected []string) {
	out, rejected = c, []string{}
	out.Images = []cloudImage{}
	for _, m := range c.Images {
		own := embedded.find(m.Slug)
		has := func(sums *string) bool { return sums != nil && *sums != "" }
		if trustedURL(m.URL) && (m.Sums == nil || trustedURL(*m.Sums)) && (has(m.Sums) || own != nil && !has(own.Sums)) {
			out.Images = append(out.Images, m)
			continue
		}
		rejected = append(rejected, m.Slug)
		if own != nil {
			out.Images = append(out.Images, *own)
		}
	}
	return out, rejected
}

func catalogURL(k *api.Kit) string {
	if own := s.Trim(k.Getenv("TEMPLATE_CATALOG_URL")); own != "" {
		return own
	}
	return defaultURL
}

// bound limits a catalog to trusted hosts, unless it comes from the mirror the
// operator chose on this host.
func bound(k *api.Kit, c catalog, from string) (catalog, []string) {
	if own := catalogURL(k); own != defaultURL && from == own {
		return c, []string{}
	}
	return c.restrict()
}

func setTo(value string, words ...string) bool {
	return slices.Contains(words, strings.ToLower(s.Trim(value)))
}

func updatesItself(k *api.Kit) bool {
	return !setTo(k.Getenv("PROXCENTER_OFFLINE"), "true", "1", "yes", "on") && !setTo(k.Getenv("TEMPLATE_CATALOG_AUTO_UPDATE"), "false", "0", "no", "off")
}

// stored is the last catalog that was fetched.
type stored struct {
	URL     string  `json:"url"`
	ETag    *string `json:"etag"`
	Fetched string  `json:"fetchedAt"`
	Catalog catalog `json:"catalog"`
}

func setting(c *api.Call, key string) (map[string]any, error) {
	v, _, err := settings.Get(c.Context(), c.DB, key, authz.DefaultTenant)
	o, _ := v.(map[string]any)
	return o, err
}

// readStored returns the fetched catalog, or nil when there is none that can be
// used.
func readStored(c *api.Call) (*stored, error) {
	o, err := setting(c, remoteKey)
	if err != nil || o == nil {
		return nil, err
	}
	found, err := parseCatalog(o["catalog"])
	if err != nil {
		return nil, nil // written by another version, or by hand
	}
	out := &stored{URL: defaultURL}
	if v, ok := o["url"].(string); ok {
		out.URL = v
	}
	if v, ok := o["etag"].(string); ok {
		out.ETag = &v
	}
	out.Fetched, _ = o["fetchedAt"].(string)
	out.Catalog, _ = bound(c.Kit, found, out.URL)
	return out, nil
}

// build tells which file the address of an image leads to today.
type build struct {
	Date    *string `json:"buildDate"`
	Release *string `json:"release"`
}

func readBuilds(c *api.Call) (map[string]*build, error) {
	o, err := setting(c, buildsKey)
	if err != nil {
		return nil, err
	}
	all, _ := o["builds"].(map[string]any)
	out := map[string]*build{}
	for slug, v := range all {
		info, _ := v.(map[string]any)
		b := &build{}
		if date, ok := info["buildDate"].(string); ok {
			b.Date = &date
		}
		if release, ok := info["release"].(string); ok {
			b.Release = &release
		}
		if b.Date != nil && *b.Date != "" || b.Release != nil && *b.Release != "" {
			out[slug] = b
		}
	}
	return out, nil
}

type catalogMeta struct {
	Source     string  `json:"source"`
	Updated    string  `json:"catalogUpdatedAt"`
	Fetched    *string `json:"fetchedAt"`
	Checked    any     `json:"lastCheckedAt"`
	Result     any     `json:"lastResult"`
	Error      any     `json:"lastError"`
	URL        *string `json:"url"`
	AutoUpdate bool    `json:"autoUpdate"`
	VerifyTLS  bool    `json:"nodeTlsVerify"`
}

// verifiesTLS tells whether nodes check the certificate of a server they
// download an image of the catalog from.
func verifiesTLS(c *api.Call) (bool, error) {
	o, err := setting(c, tlsKey)
	return o["verify"] != false, err
}

// effective returns the catalog in use and where it comes from.
func effective(c *api.Call) (catalog, catalogMeta, error) {
	fail := func(err error) (catalog, catalogMeta, error) { return catalog{}, catalogMeta{}, err }
	remote, err := readStored(c)
	if err != nil {
		return fail(err)
	}
	status, err := setting(c, statusKey)
	if err != nil {
		return fail(err)
	}
	verify, err := verifiesTLS(c)
	if err != nil {
		return fail(err)
	}
	from := catalogURL(c.Kit)
	out, meta := embedded, catalogMeta{Source: "embedded", Checked: status["lastCheckedAt"], Result: status["lastResult"], Error: status["lastError"], URL: &from, AutoUpdate: updatesItself(c.Kit), VerifyTLS: verify}
	if remote != nil {
		out, meta.Source = remote.Catalog, "remote"
		if remote.Fetched != "" {
			meta.Fetched = &remote.Fetched
		}
	}
	meta.Updated = out.Updated
	return out, meta, nil
}

// builtIn returns an image of the catalog. One that a newer catalog dropped is
// still found, so that a blueprint keeps working.
func builtIn(c *api.Call, slug string) (*cloudImage, error) {
	remote, err := readStored(c)
	if err != nil {
		return nil, err
	}
	if remote != nil {
		if m := remote.Catalog.find(slug); m != nil {
			return m, nil
		}
	}
	return embedded.find(slug), nil
}

var catalogHidden = api.Refuse(http.StatusForbidden, "The built-in image catalogue is not available to this tenant")

// hidesCatalog tells whether the provider turned the catalog off for a tenant.
func hidesCatalog(c *api.Call) (bool, error) {
	if isProvider(c) {
		return false, nil
	}
	t, err := c.Tenants.Get(c.Context(), c.Caller.Tenant)
	return !t.BuiltInCatalog, err
}

// listedImage is an image in the catalog a tenant sees.
type listedImage struct {
	cloudImage
	*build
	Custom bool `json:"isCustom"`
	Shared bool `json:"isShared"`
}

// listedCustom is an image someone added, in the same list.
type listedCustom struct {
	listedImage
	Source      string    `json:"sourceType"`
	Volume      *string   `json:"volumeId"`
	InsecureTLS bool      `json:"insecureTls"`
	Connections *[]string `json:"connectionIds,omitempty"`
	Owned       bool      `json:"ownedByCaller"`
	Grants      *grants   `json:"grants,omitempty"`
}

// asCloudImage gives an added image the form of the catalog.
func (m image) asCloudImage() cloudImage {
	out := cloudImage{Slug: m.Slug, Name: m.Name, Vendor: m.Vendor, Version: m.Version, Arch: m.Arch, Format: m.Format, DiskSize: m.DiskSize,
		MinMemory: m.MinMemory, Memory: m.Memory, MinCores: m.MinCores, Cores: m.Cores, OSType: m.OSType, Tags: []string{"custom"}, Icon: "ri-image-line"}
	if m.URL != nil {
		out.URL = *m.URL
	}
	if m.Sums != nil && *m.Sums != "" {
		out.Sums = m.Sums
	}
	if m.Tags != nil && *m.Tags != "" {
		out.Tags = slices.DeleteFunc(strings.Split(*m.Tags, ";"), func(t string) bool { return t == "" })
	}
	if i := slices.IndexFunc(embedded.Vendors, func(v vendor) bool { return v.ID == m.Vendor }); i >= 0 {
		out.Icon = embedded.Vendors[i].Icon
	}
	return out
}

// connections are the clusters a volume can be deployed on.
func (m image) connections() *[]string {
	if m.Source != "volume" {
		return nil
	}
	out := []string{}
	if m.Connection != nil && *m.Connection != "" {
		out = append(out, *m.Connection)
	}
	var all []any
	_ = json.Unmarshal(m.Copies, &all) // anything but a list has no copies
	for _, v := range all {
		o, _ := v.(map[string]any)
		if id, _ := o["connectionId"].(string); id != "" {
			out = append(out, id)
		}
	}
	return &out
}

func showCatalog(c *api.Call) error {
	if err := enter(c, mayView); err != nil {
		return err
	}
	current, meta, err := effective(c)
	if err != nil {
		return err
	}
	builds, err := readBuilds(c)
	if err != nil {
		return err
	}
	hidden, err := hidesCatalog(c)
	if err != nil {
		return err
	}
	vdc, err := chosenVDC(c)
	if err != nil {
		return err
	}
	custom, err := findImages(c, visible("image_id")+` ORDER BY t.created_at DESC`, c.Caller.Tenant, vdc)
	if err != nil {
		return err
	}
	withGrants, err := showImages(c, custom)
	if err != nil {
		return err
	}

	only := c.R.URL.Query().Get("vendor")
	images := []any{}
	if !hidden {
		for _, m := range current.Images {
			if only == "" || m.Vendor == only {
				images = append(images, listedImage{m, builds[m.Slug], false, true})
			}
		}
	}
	used := map[string]bool{}
	var usedOrder []string
	for _, m := range withGrants {
		if !used[m.Vendor] {
			used[m.Vendor] = true
			usedOrder = append(usedOrder, m.Vendor)
		}
		if only == "" || m.Vendor == only {
			images = append(images, listedCustom{listedImage{m.asCloudImage(), nil, true, m.Shared}, m.Source, m.Volume, m.InsecureTLS, m.connections(), m.Tenant == c.Caller.Tenant, m.Grants})
		}
	}
	vendors := []vendor{}
	for _, v := range current.Vendors {
		if !hidden || used[v.ID] {
			vendors = append(vendors, v)
		}
	}
	for _, id := range usedOrder {
		if !slices.ContainsFunc(current.Vendors, func(v vendor) bool { return v.ID == id }) {
			vendors = append(vendors, vendor{id, capital(id), "ri-image-line"})
		}
	}
	out := map[string]any{"images": images, "vendors": vendors, "meta": nil}
	switch {
	case isProvider(c):
		out["meta"] = meta
	case !hidden:
		// The address can hold a token or name a host of the provider.
		meta.URL, meta.Error = nil, nil
		out["meta"] = meta
	}
	return c.JSON(http.StatusOK, data{out})
}

func capital(text string) string {
	for _, r := range text {
		return strings.ToUpper(string(r)) + text[len(string(r)):]
	}
	return ""
}

// diff tells what a newer catalog changes.
type diff struct {
	Added   []string `json:"added"`
	Updated []string `json:"updated"`
	Removed []string `json:"removed"`
}

func compare(before, after catalog) diff {
	d := diff{[]string{}, []string{}, []string{}}
	old := map[string]cloudImage{}
	for _, m := range before.Images {
		old[m.Slug] = m
	}
	left := maps.Clone(old)
	for _, m := range after.Images {
		was, there := old[m.Slug]
		delete(left, m.Slug)
		if !there {
			d.Added = append(d.Added, m.Slug)
		} else if !reflect.DeepEqual(was, m) {
			d.Updated = append(d.Updated, m.Slug)
		}
	}
	for _, m := range before.Images {
		if _, gone := left[m.Slug]; gone {
			d.Removed = append(d.Removed, m.Slug)
		}
	}
	return d
}

func changeSettings(c *api.Call) error {
	if err := c.ProviderAdmin(settings.Permission); err != nil {
		return err
	}
	body, _ := readJSON(c)
	o, _ := body.(map[string]any)
	verify, ok := o["nodeTlsVerify"].(bool)
	if !ok {
		return api.Refuse(http.StatusBadRequest, "nodeTlsVerify (boolean) is required")
	}
	before, err := verifiesTLS(c)
	if err != nil {
		return err
	}
	if err := settings.Set(c.Context(), c.DB, tlsKey, authz.DefaultTenant, map[string]bool{"verify": verify}); err != nil {
		return err
	}
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "update", Category: "templates", ResourceType: "image_catalog", ResourceName: "cloud-images",
		Details: map[string]any{"setting": "nodeTlsVerify", "from": before, "to": verify}}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{map[string]bool{"nodeTlsVerify": verify}})
}
