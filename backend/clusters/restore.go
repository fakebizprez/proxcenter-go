package clusters

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

var (
	volumeForm = regexp.MustCompile(`(?s)^([A-Za-z][A-Za-z0-9\-_.]*):(.*)$`)
	// snapshotForm is a backup on a Backup Server as Proxmox VE names it. The
	// namespace is not in it: that is part of the storage.
	snapshotForm = regexp.MustCompile(`^backup/(vm|ct)/[0-9]+/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
)

// backup is a backup whose files a caller may read.
type backup struct {
	cluster
	storage, volume, node string
	path                  string // of the file, or ""
}

// noBackup never tells whether the storage or the backup exists.
func noBackup() error { return api.Refuse(http.StatusForbidden, "Backup not accessible") }

// openBackup checks that the caller may read a backup and finds the node to read
// it on. missing is the answer to a request that does not name the backup.
func openBackup(c *api.Call, path, missing string) (b backup, err error) {
	if err := c.Can("backup.view", authz.Connection(c.Param("id"))); err != nil {
		return b, err
	}
	q := c.R.URL.Query()
	b.storage, b.path = q.Get("storage"), path
	if b.storage == "" || q.Get("volume") == "" || path == "" {
		return b, api.Refuse(http.StatusBadRequest, missing)
	}
	volume, allowed, err := mayRead(c, b.storage, q.Get("volume"))
	if err != nil {
		return b, err
	}
	b.volume = volume
	if b.cluster, err = load(c); err != nil {
		return b, err
	}
	b.conn.ID = "" // no other node of the cluster answers for this one
	resources, _, err := b.rows("/cluster/resources")
	if s := (*proxmox.StatusError)(nil); err != nil && !errors.As(err, &s) {
		return b, err
	}
	if b.node = backupNode(resources, b.storage, allowed); b.node == "" {
		if allowed != nil {
			return b, noBackup()
		}
		return b, api.Refuse(http.StatusInternalServerError, "No available node found with storage access")
	}
	return b, nil
}

// mayRead returns the full name of a volume the tenant may read, and the nodes
// it may be read on, nil for all. The service token could read any backup, so a
// tenant with a virtual datacenter is held to the namespaces bound to that.
func mayRead(c *api.Call, storage, volume string) (string, tenant.Set, error) {
	id := c.Param("id")
	prefix, rest := "", volume
	if m := volumeForm.FindStringSubmatch(volume); m != nil {
		prefix, rest = m[1], m[2]
	}
	infra, err := c.Infra()
	if err != nil {
		return "", nil, err
	}
	if infra.Kind == tenant.Provider || infra.Kind == tenant.MSP && infra.Owned.Has(id) {
		if prefix == "" {
			volume = storage + ":" + volume
		}
		return volume, nil, nil
	}
	on := infra.VDC.On(id)
	if infra.Kind != tenant.IaaS || !on.Storages.Has(storage) || prefix != "" && prefix != storage || !snapshotForm.MatchString(rest) {
		return "", nil, noBackup()
	}
	var bound bool
	err = c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM vdc_pbs_pve_storages s JOIN vdc_pbs_namespaces n ON n.id = s.vdc_pbs_namespace_id JOIN vdcs v ON v.id = n.vdc_id
		WHERE s.pve_connection_id = $1 AND s.pve_storage_name = $2 AND v.tenant_id = $3 AND v.enabled AND v.connection_id = $1)`, id, storage, c.Caller.Tenant).Scan(&bound)
	if err != nil {
		return "", nil, err
	}
	if !bound {
		return "", nil, noBackup()
	}
	if len(on.Nodes) == 0 {
		return storage + ":" + rest, nil, nil
	}
	return storage + ":" + rest, on.Nodes, nil
}

// backupNode chooses the node to read a backup on: one that is up and has the
// storage, else one that has it, else one that is up.
func backupNode(resources []row, storage string, allowed tenant.Set) string {
	var having, up []string
	for _, r := range resources {
		node := text(r["node"])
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

// ask sends a request about the backup. Only the node of the connection is
// asked, and the caller gets the answer of Proxmox with its status.
func (b backup) ask(what string) (*http.Response, error) {
	ctx, cancel := context.WithCancel(b.ctx)
	late := time.AfterFunc(5*time.Minute, cancel)
	defer late.Stop()
	address := strings.TrimSuffix(b.conn.BaseURL, "/") + "/api2/json/nodes/" + proxmox.Escape(b.node) + "/storage/" + proxmox.Escape(b.storage) + "/file-restore/" + what + "?" +
		proxmox.Form{{"volume", b.volume}, {"filepath", base64.StdEncoding.EncodeToString([]byte(b.path))}}.Encode()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	r.Header.Set("Authorization", "PVEAPIToken="+string(b.conn.Token))
	res, err := b.Proxmox.Transport(b.conn).RoundTrip(r)
	if err != nil {
		cancel()
		return nil, err
	}
	res.Body = &closer{res.Body, cancel}
	return res, nil
}

type closer struct {
	io.ReadCloser
	cancel func()
}

func (c *closer) Close() error {
	defer c.cancel()
	return c.ReadCloser.Close()
}

const mostError = 1 << 20

// refused passes on an answer that is not a success.
func refused(res *http.Response, parsed bool) error {
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, mostError))
	if err != nil {
		return err
	}
	message := fmt.Sprintf("PVE error: %d", res.StatusCode)
	var said any
	if !parsed || json.Unmarshal(body, &said) != nil || said == nil {
		return &api.Refusal{Status: res.StatusCode, Body: row{"error": message, "details": string(body)}}
	}
	answer, _ := said.(row)
	errs, _ := answer["errors"].(row)
	return &api.Refusal{Status: res.StatusCode, Body: row{"error": or(errs["volume"], answer["message"], message), "details": said}}
}

func listBackup(c *api.Call) error {
	path := cmp.Or(c.R.URL.Query().Get("filepath"), "/")
	b, err := openBackup(c, path, "Missing required parameters: storage, volume")
	if err != nil {
		return err
	}
	res, err := b.ask("list")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if err := refused(res, true); err != nil {
		return err
	}
	var answer struct {
		Data any `json:"data"`
	}
	if err := json.NewDecoder(res.Body).Decode(&answer); err != nil {
		return err
	}
	entries, _ := objects(answer.Data)
	locale := ""
	if cookie, err := c.R.Cookie("NEXT_LOCALE"); err == nil {
		locale = cookie.Value
	}
	files := []row{}
	for _, e := range entries {
		files = append(files, fileOf(e, locale))
	}
	slices.SortStableFunc(files, func(a, b row) int {
		if a["browsable"] != b["browsable"] {
			if a["browsable"] == true {
				return -1
			}
			return 1
		}
		return loose.Compare(text(a["name"]), text(b["name"]))
	})
	return c.JSON(http.StatusOK, data{row{"path": path, "storage": b.storage, "volume": b.volume, "node": b.node, "files": files}})
}

func fileOf(e row, locale string) row {
	kinds := map[string]string{"d": "directory", "v": "virtual", "l": "symlink", "h": "hardlink"}
	kind := cmp.Or(kinds[text(e["type"])], "file")
	size, _ := loose.Numeric(e["size"])
	f := row{"name": fileName(e), "type": kind, "size": size, "sizeFormatted": formatBytes(size), "mtimeFormatted": "-", "browsable": kind == "directory" || kind == "virtual"}
	for _, key := range []string{"mtime", "leaf"} {
		if v, ok := e[key]; ok {
			f[key] = v
		}
	}
	if at, _ := loose.Numeric(e["mtime"]); at != 0 {
		f["mtimeFormatted"] = localTime(time.UnixMilli(int64(at*1000)), locale)
	}
	return f
}

var (
	base64Form = regexp.MustCompile(`^[A-Za-z0-9+/]+=*$`)
	plainForm  = regexp.MustCompile(`^[\x20-\x7E]+$`)
)

// fileName returns the name of a file. For a Backup Server, Proxmox may give no
// text and the path in base64.
func fileName(e row) string {
	name := loose.Text(or(e["text"], e["filepath"], e["filename"], ""))
	if path := text(e["filepath"]); !loose.Truthy(e["text"]) && len(path) >= 8 && base64Form.MatchString(path) {
		path = strings.TrimRight(path, "=")
		if len(path)%4 == 1 {
			path = path[:len(path)-1]
		}
		if plain, err := base64.RawStdEncoding.DecodeString(path); err == nil && plainForm.Match(plain) {
			return strings.TrimPrefix(string(plain), "/")
		}
	}
	return name
}

// localTime writes a time as toLocaleString does in the languages of the
// interface, in the time zone of the server.
func localTime(t time.Time, locale string) string {
	t = t.Local()
	half := map[string][2]string{"zh-TW": {"上午", "下午"}, "ko": {"오전", "오후"}}[locale][t.Hour()/12]
	switch locale {
	case "fr":
		return t.Format("02/01/2006 15:04:05")
	case "de":
		return t.Format("2.1.2006, 15:04:05")
	case "es":
		return t.Format("2/1/2006, ") + strconv.Itoa(t.Hour()) + t.Format(":04:05")
	case "zh-CN":
		return t.Format("2006/1/2 15:04:05")
	case "zh-TW":
		return t.Format("2006/1/2 ") + half + t.Format("3:04:05")
	case "ko":
		return t.Format("2006. 1. 2. ") + half + t.Format(" 3:04:05")
	}
	return t.Format("1/2/2006, 3:04:05 PM")
}

func downloadBackup(c *api.Call) error {
	path := c.R.URL.Query().Get("filepath")
	b, err := openBackup(c, path, "Missing required parameters: storage, volume, filepath")
	if err != nil {
		return err
	}
	res, err := b.ask("download")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if err := refused(res, true); err != nil {
		return err
	}
	name := cmp.Or(path[strings.LastIndex(path, "/")+1:], "download")
	if c.R.URL.Query().Get("directory") == "1" {
		name += ".tar.zst" // Proxmox packs a folder
	}
	h := c.W.Header()
	h.Set("Content-Type", cmp.Or(res.Header.Get("Content-Type"), "application/octet-stream"))
	h.Set("Content-Disposition", `attachment; filename="`+proxmox.Escape(name)+`"`)
	if res.ContentLength >= 0 {
		h.Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
	}
	c.W.WriteHeader(http.StatusOK)
	if _, err := io.Copy(c.W, res.Body); err != nil {
		if c.Context().Err() == nil {
			c.Log.Error("a download from a backup broke off", "connection", b.id, "volume", b.volume, "error", err)
		}
		panic(http.ErrAbortHandler) // or half a file would look whole
	}
	return nil
}

var (
	textEndings = []string{
		".txt", ".log", ".conf", ".cfg", ".ini", ".yaml", ".yml", ".json", ".xml", ".sh", ".bash", ".zsh", ".fish",
		".py", ".js", ".ts", ".jsx", ".tsx", ".css", ".scss", ".html", ".htm", ".md", ".rst", ".csv", ".env", ".gitignore", ".dockerignore",
		".php", ".rb", ".go", ".rs", ".java", ".c", ".cpp", ".h", ".hpp", ".sql", ".toml", ".properties", ".service", ".timer", ".socket",
		".cron", ".crontab", ".htaccess", ".nginx", ".apache",
	}
	pictures = [][2]string{
		{".jpg", "image/jpeg"}, {".jpeg", "image/jpeg"}, {".png", "image/png"}, {".gif", "image/gif"}, {".webp", "image/webp"}, {".svg", "image/svg+xml"}, {".ico", "image/x-icon"}, {".bmp", "image/bmp"},
	}
)

const mostPreview = 500 * 1024

func previewBackup(c *api.Call) error {
	const missing = "Missing required parameters"
	q := c.R.URL.Query()
	path := q.Get("filepath")
	if err := c.Can("backup.view", authz.Connection(c.Param("id"))); err != nil {
		return err
	}
	if q.Get("storage") == "" || q.Get("volume") == "" || path == "" {
		return api.Refuse(http.StatusBadRequest, missing)
	}
	name := path[strings.LastIndex(path, "/")+1:]
	ending := "." + strings.ToLower(name[strings.LastIndex(name, ".")+1:])
	isText := slices.Contains(textEndings, ending) || strings.HasPrefix(name, ".")
	mime, endings := "", []string{}
	for _, p := range pictures {
		endings = append(endings, p[0])
		if p[0] == ending {
			mime = p[1]
		}
	}
	if !isText && mime == "" {
		return &api.Refusal{Status: http.StatusBadRequest, Body: row{
			"error": "File type not supported for preview", "supportedText": strings.Join(textEndings[:10], ", ") + "...", "supportedImages": strings.Join(endings, ", "),
		}}
	}
	b, err := openBackup(c, path, missing)
	if err != nil {
		return err
	}
	res, err := b.ask("download")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if err := refused(res, false); err != nil {
		return err
	}
	content, err := io.ReadAll(io.LimitReader(res.Body, mostPreview+1))
	if err != nil {
		return err
	}
	size, cut := int64(len(content)), len(content) > mostPreview
	if cut {
		content, size = content[:mostPreview], max(size, res.ContentLength)
	}
	shown := row{"filename": name, "extension": ending, "size": size}
	if isText {
		s, ok := plainText(content, cut)
		if !ok {
			return api.Refuse(http.StatusBadRequest, "File appears to be binary, not text")
		}
		shown["type"], shown["content"], shown["truncated"], shown["truncatedAt"] = "text", s, cut, nil
		if cut {
			shown["truncatedAt"] = mostPreview
		}
		return c.JSON(http.StatusOK, data{shown})
	}
	if cut {
		return &api.Refusal{Status: http.StatusRequestEntityTooLarge, Body: row{"error": "File too large for preview", "size": size, "maxSize": mostPreview}}
	}
	encoded := base64.StdEncoding.EncodeToString(content)
	shown["type"], shown["mimeType"], shown["base64"], shown["dataUrl"] = "image", mime, encoded, "data:"+mime+";base64,"+encoded
	return c.JSON(http.StatusOK, data{shown})
}

// plainText returns the content of a file as a text, unless it looks like a binary
// one. As in Node, that also catches texts mostly in a script that takes three
// bytes for a letter.
func plainText(content []byte, cut bool) (string, bool) {
	if bytes.IndexByte(content, 0) >= 0 {
		return "", false
	}
	for i := 0; cut && i < utf8.UTFMax-1 && len(content) > 0; i++ {
		if r, size := utf8.DecodeLastRune(content); r != utf8.RuneError || size != 1 {
			break
		}
		content = content[:len(content)-1] // half a letter
	}
	letters := 0
	for _, r := range string(content) {
		if r > 0x1f && (r < 0x7f || r > 0x9f) {
			letters += utf16.RuneLen(r)
		}
	}
	return string(content), len(content) <= 100 || float64(letters) >= math.Ceil(float64(len(content))*0.7)
}
