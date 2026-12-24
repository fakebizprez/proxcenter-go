package templates

import (
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// checkImage tells whether a storage already has the file of an image.
func checkImage(c *api.Call) error {
	if _, err := c.Scope(mayView); err != nil {
		return err
	}
	q := c.R.URL.Query()
	connection, node, storage, slug := q.Get("connectionId"), q.Get("node"), q.Get("storage"), q.Get("imageSlug")
	if connection == "" || node == "" || storage == "" || slug == "" {
		return api.Refuse(http.StatusBadRequest, "Missing required params: connectionId, node, storage, imageSlug")
	}
	if err := c.Can(mayView, authz.Node(connection, node)); err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	if scope, limited := infra.Mask(); limited && !scope.On(connection).Storages.Has(storage) {
		return api.Refuse(http.StatusForbidden, `Storage "`+storage+`" is not authorised for this tenant.`)
	}
	m, err := builtIn(c, slug)
	if err != nil {
		return err
	}
	if m != nil {
		hidden, err := hidesCatalog(c)
		if err != nil {
			return err
		}
		if hidden {
			return catalogHidden
		}
	} else {
		vdc, err := chosenVDC(c)
		if err != nil {
			return err
		}
		custom, err := findImage(c, vdc, slug)
		if err != nil {
			return err
		}
		if custom == nil {
			return api.Refuse(http.StatusBadRequest, "Unknown image slug")
		}
		as := custom.asCloudImage()
		m = &as
	}
	conn, err := c.PVE(connection)
	if err != nil {
		return err
	}
	out := struct {
		Exists bool   `json:"exists"`
		Volume any    `json:"volid"`
		File   string `json:"filename"`
	}{File: m.URL[strings.LastIndexByte(m.URL, '/')+1:]}
	// A storage that cannot be read counts as one without the image: the
	// deployment downloads it and says what is wrong.
	content, _ := proxmox.Get[[]loose.Object](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(node)+"/storage/"+proxmox.Escape(storage)+"/content")
	for _, v := range content {
		volume := v.String("volid")
		name := volume[strings.LastIndexByte(volume, '/')+1:]
		if name == out.File || strings.Contains(name, m.Slug) {
			out.Exists = true
			if volume != "" {
				out.Volume = volume
			}
			break
		}
	}
	return c.JSON(http.StatusOK, data{out})
}

var (
	ownerOf = regexp.MustCompile(`(?:^|[:/])(?:base|vm)-(\d+)-disk-\d+`)
	drive   = regexp.MustCompile(`^(scsi|sata|virtio|ide)\d+$`)
)

// hints are the settings an image was taken with.
type hints struct {
	BIOS       string `json:"bios"`
	Machine    string `json:"machine"`
	TPM        bool   `json:"tpm"`
	Display    string `json:"vga,omitempty"`
	Bus        string `json:"diskBus,omitempty"`
	OSType     string `json:"ostype,omitempty"`
	Controller string `json:"scsihw,omitempty"`
}

func hintsOf(config loose.Object, volume string) hints {
	h := hints{BIOS: "seabios", Machine: "i440fx", TPM: config.String("tpmstate0") != "", OSType: config.String("ostype"), Controller: config.String("scsihw")}
	if config["bios"] == "ovmf" {
		h.BIOS = "ovmf"
	}
	if strings.Contains(loose.Text(config["machine"]), "q35") {
		h.Machine = "q35"
	}
	switch display, _, _ := strings.Cut(loose.Text(config["vga"]), ","); display {
	case "std", "serial0", "qxl", "virtio", "vmware":
		h.Display = display
	case "":
		h.Display = "std"
	}
	keys := make([]string, 0, len(config))
	for key := range config {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		bus := drive.FindStringSubmatch(key)
		on, _, _ := strings.Cut(config.String(key), ",")
		if bus != nil && on != "" && (on == volume || strings.HasPrefix(on, volume+"/")) {
			h.Bus = bus[1]
			break
		}
	}
	return h
}

// hardwareHints returns the settings of the template behind a volume, and
// nothing else of it. They are a help, so any failure gives none.
func hardwareHints(c *api.Call) error {
	if _, err := c.Scope(mayCreate); err != nil {
		return err
	}
	q := c.R.URL.Query()
	slug, connection := q.Get("imageSlug"), q.Get("connectionId")
	if slug == "" || connection == "" {
		return api.Refuse(http.StatusBadRequest, "imageSlug and connectionId are required")
	}
	if err := c.Can(mayCreate, authz.Connection(connection)); err != nil {
		return err
	}
	found, err := findHints(c, slug, connection)
	if err != nil {
		c.Log.Error("cannot read the hints of an image", "error", err)
	}
	return c.JSON(http.StatusOK, data{found})
}

func findHints(c *api.Call, slug, connection string) (*hints, error) {
	vdc, err := chosenVDC(c)
	if err != nil {
		return nil, err
	}
	m, err := findImage(c, vdc, slug)
	if err != nil || m == nil || m.Source != "volume" {
		return nil, err
	}
	here, ok := m.on(connection)
	if !ok || here.Connection == nil || here.Volume == nil {
		return nil, nil
	}
	owner := ownerOf.FindStringSubmatch(*here.Volume)
	if owner == nil {
		return nil, nil
	}
	conn, err := c.PVE(*here.Connection)
	if err != nil {
		return nil, err
	}
	guests, err := proxmox.Get[[]loose.Object](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		return nil, err
	}
	vmid, err := strconv.Atoi(owner[1])
	if err != nil {
		return nil, err
	}
	for _, g := range guests {
		if id, ok := loose.Whole(g["vmid"]); !ok || id != vmid || g["type"] != "qemu" {
			continue
		}
		if g.String("node") == "" {
			break
		}
		config, err := proxmox.Get[loose.Object](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(g.String("node"))+"/qemu/"+strconv.Itoa(vmid)+"/config")
		if err != nil {
			return nil, err
		}
		h := hintsOf(config, *here.Volume)
		return &h, nil
	}
	return nil, nil
}

// networkOption is a network of a vDC, for the choice of a bridge.
type networkOption struct {
	Name       string  `json:"pveName" db:"pve_name"`
	Shown      string  `json:"displayName" db:"shown"`
	VDC        string  `json:"vdc" db:"slug"`
	VDCID      string  `json:"vdcId" db:"id"`
	Connection string  `json:"connectionId" db:"connection_id"`
	Subnet     *subnet `json:"subnet" db:"-"`
	CIDR       *string `json:"-" db:"cidr"`
	Gateway    *string `json:"-" db:"gateway"`
	DNS        *string `json:"-" db:"dns_servers"`
}

type subnet struct {
	CIDR    string   `json:"cidr"`
	Gateway string   `json:"gateway"`
	DNS     []string `json:"dnsServers"`
}

func networkOptions(c *api.Call) error {
	if err := enter(c, mayView); err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT n.pve_name, coalesce(nullif(n.display_name, ''), n.pve_name) AS shown, v.slug, v.id, v.connection_id, s.cidr, s.gateway, s.dns_servers
		FROM vdcs v JOIN vdc_vnets n ON n.vdc_id = v.id LEFT JOIN vdc_subnets s ON s.vnet_id = n.id WHERE v.tenant_id = $1 AND v.enabled ORDER BY v.created_at, n.created_at`, c.Caller.Tenant)
	if err != nil {
		return err
	}
	options, err := pgx.CollectRows(rows, pgx.RowToStructByName[networkOption])
	if err != nil {
		return err
	}
	for i, o := range options {
		if o.CIDR == nil {
			continue
		}
		s := &subnet{*o.CIDR, *o.Gateway, []string{}}
		if o.DNS != nil {
			for _, server := range strings.Split(*o.DNS, ",") {
				if server = strings.TrimSpace(server); server != "" {
					s.DNS = append(s.DNS, server)
				}
			}
		}
		options[i].Subnet = s
	}
	slices.SortStableFunc(options, func(a, b networkOption) int { return strings.Compare(a.Shown, b.Shown) })
	return c.JSON(http.StatusOK, data{map[string]any{"options": options}})
}
