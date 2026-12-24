package filerestore

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// backup is a source the caller may read, with all that is needed to read it
// after the request has been answered.
type backup struct {
	source
	client *proxmox.Client
	conn   proxmox.Connection
	node   string // that reads a storage of Proxmox VE
	volume string // with its storage
	// direct is the address of that node, when it is not the one of the
	// connection. A download from another node is held whole in the memory of the
	// connection's node, which fails at 2 GiB.
	direct string
	// private hides the addresses of the servers, from a tenant that only has
	// virtual datacenters there.
	private bool
}

// hide replaces an error of the connection, which can name an address or a
// certificate the caller may not know. What the server itself said stays.
func hide(private bool, err error) error {
	var said *proxmox.StatusError
	if err == nil || !private || errors.As(err, &said) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return err
	}
	return errors.New("the server cannot be reached")
}

// dots refuses a name that would lead a request to another address.
func dots(name string) error {
	if name == "." || name == ".." {
		return api.Refuse(http.StatusBadRequest, "Invalid storage name")
	}
	return nil
}

func (src source) label() string {
	if src.Kind == "pve" {
		return src.Storage + ":" + src.Volume
	}
	ns := src.namespace()
	if ns != "" {
		ns += "/"
	}
	return fmt.Sprintf("%s:%s%s/%s/%d (%s)", src.Datastore, ns, src.Type, src.ID, src.Time, src.Archive)
}

// openSource checks that the caller may read a backup.
func openSource(c *api.Call, src source) (backup, error) {
	on, open := authz.Connection(src.Connection), openStorage
	if src.Kind == "pbs" {
		on, open = authz.Resource{Kind: authz.KindPBS, ID: src.Server}, openServer
	}
	if err := c.Can("backup.view", on); err != nil {
		return backup{}, err
	}
	infra, err := c.Infra()
	if err != nil {
		return backup{}, err
	}
	return open(c, infra, backup{source: src, client: c.Proxmox, private: infra.Kind == tenant.IaaS})
}

func openServer(c *api.Call, infra tenant.Infra, b backup) (backup, error) {
	src := b.source
	allowed, all, err := infra.CheckBackupServer(src.Server)
	if err != nil {
		return b, err
	}
	if !all && !slices.Contains(allowed, tenant.Namespace{Datastore: src.Datastore, Namespace: src.namespace()}) {
		return b, api.Refuse(http.StatusForbidden, "Backup not accessible for this tenant")
	}
	if err := dots(src.Datastore); err != nil {
		return b, err
	}
	if all {
		b.conn, err = c.PBS(src.Server)
	} else {
		b.conn, err = c.Loader.PBSUnchecked(c.Context(), src.Server)
	}
	if errors.Is(err, proxmox.ErrNotFound) {
		return b, api.Refuse(http.StatusInternalServerError, "PBS Connection not found: "+src.Server)
	}
	return b, err
}

var (
	volumeForm = regexp.MustCompile(`(?s)^([A-Za-z][A-Za-z0-9\-_.]*):(.*)$`)
	// snapshotForm is a backup on a Backup Server as Proxmox VE names it. The
	// namespace is not in it: that is part of the storage.
	snapshotForm = regexp.MustCompile(`^backup/(vm|ct)/[0-9]+/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
)

// noBackup never tells whether the storage or the backup exists.
func noBackup() error { return api.Refuse(http.StatusForbidden, "Backup not accessible") }

func openStorage(c *api.Call, infra tenant.Infra, b backup) (backup, error) {
	src := b.source
	volume, allowed, err := mayRead(c, infra, src)
	if err != nil {
		return b, err
	}
	if err := dots(src.Storage); err != nil {
		return b, err
	}
	b.volume = volume
	b.conn, err = c.PVE(src.Connection)
	if errors.Is(err, proxmox.ErrNotFound) {
		return b, api.Refuse(http.StatusInternalServerError, "Connection not found: "+src.Connection)
	}
	if err != nil {
		return b, err
	}
	only := b.conn
	only.ID = "" // no other node of the cluster answers for this one
	resources, err := ask(c.Context(), c.Proxmox, only, proxmox.Request{Path: "/cluster/resources"})
	if refused := (*proxmox.StatusError)(nil); err != nil && !errors.As(err, &refused) {
		return b, err
	}
	if b.node = nodeFor(objects(resources), src.Storage, allowed); b.node == "" {
		if allowed != nil {
			return b, noBackup()
		}
		return b, api.Refuse(http.StatusInternalServerError, "No available node found with storage access")
	}
	b.direct, err = directURL(c, b.conn, src.Connection, b.node)
	return b, err
}

// mayRead returns the full name of a volume the tenant may read, and the nodes
// it may be read on, nil for all. The service token could read any backup, so a
// tenant with a virtual datacenter is held to the namespaces bound to that.
func mayRead(c *api.Call, infra tenant.Infra, src source) (string, tenant.Set, error) {
	prefix, rest := "", src.Volume
	if m := volumeForm.FindStringSubmatch(src.Volume); m != nil {
		prefix, rest = m[1], m[2]
	}
	if infra.Kind == tenant.Provider || infra.Kind == tenant.MSP && infra.Owned.Has(src.Connection) {
		if prefix == "" {
			return src.Storage + ":" + src.Volume, nil, nil
		}
		return src.Volume, nil, nil
	}
	on := infra.VDC.On(src.Connection)
	if infra.Kind != tenant.IaaS || !on.Storages.Has(src.Storage) || prefix != "" && prefix != src.Storage || !snapshotForm.MatchString(rest) {
		return "", nil, noBackup()
	}
	var bound bool
	err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM vdc_pbs_pve_storages s JOIN vdc_pbs_namespaces n ON n.id = s.vdc_pbs_namespace_id JOIN vdcs v ON v.id = n.vdc_id
		WHERE s.pve_connection_id = $1 AND s.pve_storage_name = $2 AND v.tenant_id = $3 AND v.enabled AND v.connection_id = $1)`, src.Connection, src.Storage, c.Caller.Tenant).Scan(&bound)
	if err != nil {
		return "", nil, err
	}
	if !bound {
		return "", nil, noBackup()
	}
	if len(on.Nodes) == 0 {
		return src.Storage + ":" + rest, nil, nil
	}
	return src.Storage + ":" + rest, on.Nodes, nil
}

// nodeFor chooses the node to read a backup on: one that is up and has the
// storage, else one that has it, else one that is up.
func nodeFor(resources []row, storage string, allowed tenant.Set) string {
	var having, up []string
	for _, r := range resources {
		node := loose.Text(r["node"])
		if node == "" || allowed != nil && !allowed.Has(node) {
			continue
		}
		switch {
		case r["type"] == "storage" && r["storage"] == storage && r["status"] == "available":
			having = append(having, node)
		case r["type"] == "node" && r["status"] == "online":
			up = append(up, node)
		}
	}
	for _, node := range having {
		if slices.Contains(up, node) {
			return node
		}
	}
	return append(append(having, up...), "")[0]
}

// directURL returns the address of a node, or "" when the connection leads there
// already or the address is not known.
func directURL(c *api.Call, conn proxmox.Connection, connection, node string) (string, error) {
	var ip string
	err := c.DB.QueryRow(c.Context(), `SELECT ip FROM "ManagedHost" WHERE "connectionId" = $1 AND node = $2 AND enabled AND ip IS NOT NULL LIMIT 1`, connection, node).Scan(&ip)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	u, err := url.Parse(conn.BaseURL)
	if err != nil || ip == "" || u.Hostname() == ip || strings.EqualFold(u.Hostname(), node) {
		return "", nil
	}
	host := ip
	if strings.Contains(ip, ":") {
		host = "[" + ip + "]"
	}
	if port := u.Port(); port != "" {
		host = net.JoinHostPort(ip, port)
	}
	return u.Scheme + "://" + host, nil
}

func encoded(path string) string { return base64.StdEncoding.EncodeToString([]byte(path)) }

// snapshot names the backup for a Backup Server.
func (b *backup) snapshot() proxmox.Form {
	return proxmox.Form{{"backup-type", b.Type}, {"backup-id", b.ID}, {"backup-time", strconv.FormatInt(b.Time, 10)}}
}

func (b *backup) inNamespace(form proxmox.Form) string {
	if ns := b.namespace(); ns != "" {
		form.Add("ns", ns)
	}
	return form.Encode()
}

// download is what arrives from the backup.
type download struct {
	io.ReadCloser
	packed bool // as tar.zst, else the file as it is
}

const mostRefusal = 1 << 20

// open starts to read an item. count gets the bytes as they arrive, and warn
// what the user should know. A source that says nothing for the time of stall
// while somebody reads fails.
func (b *backup) open(ctx context.Context, path string, folder bool, stall time.Duration, count func(int), warn func(string)) (*download, error) {
	var address, token string
	packed := true
	if b.Kind == "pve" {
		// Packed for a file too: that keeps its mode, owner and time.
		address = "/api2/json/nodes/" + proxmox.Escape(b.node) + "/storage/" + proxmox.Escape(b.Storage) + "/file-restore/download?" +
			proxmox.Form{{"volume", b.volume}, {"filepath", encoded(path)}, {"tar", "1"}}.Encode()
		token = "PVEAPIToken="
	} else {
		form := b.snapshot()
		form.Add("filepath", encoded(b.Archive+"/"+strings.Join(segments(path), "/")))
		address = "/api2/json/admin/datastore/" + proxmox.Escape(b.Datastore) + "/pxar-file-download?" + b.inNamespace(form)
		if packed = folder; folder {
			address += "&tar=1"
		}
		token = "PBSAPIToken="
	}
	ctx, cancel := context.WithCancelCause(ctx)
	get := func(base string) (*http.Response, error) {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(base, "/")+address, nil)
		if err != nil {
			return nil, err
		}
		r.Header.Set("Authorization", token+string(b.conn.Token))
		return b.client.Transport(b.conn).RoundTrip(r)
	}
	base := cmp.Or(b.direct, b.conn.BaseURL)
	res, err := get(base)
	if err != nil && ctx.Err() == nil && b.direct != "" {
		at := " at " + b.direct + " (" + err.Error() + ")"
		if b.private {
			at = ""
		}
		warn(fmt.Sprintf("Storage node %s not reachable%s: downloading through the connection's node, which buffers each download in memory and cannot serve 2 GiB or more", b.node, at))
		b.direct = "" // for the rest of the job
		res, err = get(b.conn.BaseURL)
	}
	if err != nil {
		cancel(nil)
		return nil, hide(b.private, err)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		defer cancel(nil)
		defer res.Body.Close()
		said, _ := io.ReadAll(io.LimitReader(res.Body, mostRefusal))
		return nil, fmt.Errorf("Download failed (%s)", refusal(res.StatusCode, said))
	}
	return &download{&watched{ReadCloser: res.Body, ctx: ctx, cancel: cancel, stall: stall, count: count, private: b.private}, packed}, nil
}

// refusal words an answer that is not a download.
func refusal(status int, said []byte) string {
	message := "HTTP " + strconv.Itoa(status)
	var answer struct {
		Message any            `json:"message"`
		Errors  map[string]any `json:"errors"`
		Error   any            `json:"error"`
	}
	if json.Unmarshal(said, &answer) != nil {
		if text := []rune(strings.TrimSpace(string(said))); len(text) > 0 {
			message += ": " + string(text[:min(300, len(text))])
		}
		return message
	}
	return cmp.Or(loose.Text(answer.Message), loose.Text(answer.Errors["volume"]), loose.Text(answer.Errors["filepath"]), loose.Text(answer.Error), message)
}

// watched is a body that fails when it stays silent. The time only runs while
// somebody reads, so a slow guest does not count.
type watched struct {
	io.ReadCloser
	ctx    context.Context
	cancel context.CancelCauseFunc
	stall  time.Duration
	count  func(int)
	// private hides what an error of the connection says.
	private bool
}

func (w *watched) Read(p []byte) (int, error) {
	late := time.AfterFunc(w.stall, func() {
		w.cancel(fmt.Errorf("Backup read stalled: no data received for %d s", int(w.stall.Seconds())))
	})
	defer late.Stop()
	n, err := w.ReadCloser.Read(p)
	w.count(n)
	if cause := context.Cause(w.ctx); err != nil && err != io.EOF && cause != nil {
		return n, cause
	}
	return n, hide(w.private, err)
}

func (w *watched) Close() error {
	w.cancel(nil)
	return w.ReadCloser.Close()
}

// leaf is an entry of a listing.
type leaf struct {
	path string
	kind string // "file", "directory", "symlink" or "other"
	size int64
}

// list reads one folder of the backup, in the order of the names.
func (b *backup) list(ctx context.Context, folder string) ([]leaf, error) {
	var raw json.RawMessage
	var err error
	if b.Kind == "pve" {
		raw, err = b.client.PVE(ctx, b.conn, proxmox.Request{Slow: true, Path: "/nodes/" + proxmox.Escape(b.node) + "/storage/" + proxmox.Escape(b.Storage) + "/file-restore/list?" +
			proxmox.Form{{"volume", b.volume}, {"filepath", encoded(folder)}}.Encode()})
	} else {
		form := b.snapshot()
		form.Add("filepath", encoded("/"+b.Archive+strings.TrimRight(folder, "/")))
		raw, err = b.client.PBS(ctx, b.conn, proxmox.Request{Slow: true, Path: "/admin/datastore/" + proxmox.Escape(b.Datastore) + "/catalog?" + b.inNamespace(form)})
	}
	answer, err := decode(raw, err)
	if err != nil {
		return nil, hide(b.private, err)
	}
	names, leaves := []string{}, map[string]leaf{}
	for _, e := range objects(answer) {
		name := ""
		for _, field := range []string{"text", "filename", "name"} {
			if v := e[field]; v != nil {
				name = loose.Text(v)
				break
			}
		}
		// Anything but one name cannot come from a listing.
		if _, twice := leaves[name]; twice || name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
			continue
		}
		l := leaf{path: strings.TrimRight(folder, "/") + "/" + name, kind: "other"}
		switch {
		case e["type"] == "d" || e["type"] == "v":
			l.kind = "directory"
		case e["type"] == "f":
			l.kind = "file"
			if size, ok := e["size"].(float64); ok && size > 0 {
				l.size = int64(size)
			}
		case e["type"] == "l":
			l.kind = "symlink"
		case e["leaf"] == false:
			l.kind = "directory"
		}
		names, leaves[name] = append(names, name), l
	}
	slices.SortStableFunc(names, loose.Compare)
	out := make([]leaf, len(names))
	for i, name := range names {
		out[i] = leaves[name]
	}
	return out, nil
}

const mostLeaves = 200_000

// walk lists everything below a folder. All of a folder comes before what is
// further down.
func (b *backup) walk(ctx context.Context, folder string, seen func(leaf)) error {
	count := 0
	for left := []string{folder}; len(left) > 0; {
		if err := ctx.Err(); err != nil {
			return err
		}
		at := left[len(left)-1]
		left = left[:len(left)-1]
		found, err := b.list(ctx, at)
		if err != nil {
			return err
		}
		for _, l := range found {
			if count++; count > mostLeaves {
				return fmt.Errorf("The selection has more than %d entries: restore it in smaller parts or over SSH", mostLeaves)
			}
			seen(l)
		}
		for _, l := range slices.Backward(found) {
			if l.kind == "directory" {
				left = append(left, l.path)
			}
		}
	}
	return nil
}

func decode(raw json.RawMessage, failed error) (v any, err error) {
	if failed != nil || raw == nil {
		return nil, failed
	}
	err = json.Unmarshal(raw, &v)
	return v, err
}
