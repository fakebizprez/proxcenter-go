// Package configbackup saves the configuration in a file under a passphrase,
// and restores it. Ported from legacy/frontend/src/lib/config-backup and
// app/api/v1/admin/config-backup. Go and Node read each other's files.
//
// Intended differences from Node:
//
//   - A restore locks the tables it replaces. Two at once, or a change
//     meanwhile, would leave a mix of both.
//   - A file that leaves no super admin who can sign in is refused, because the
//     first visitor could then set up the server as a new one.
//   - The row in the audit log is part of the restore, and an export is only
//     handed out once it is written down.
//   - A file with numbers that scrypt cannot take is invalid. Node crashes. So
//     is one whose key needs more than 256 MiB to make.
//   - Large numbers keep all their digits.
//   - The system roles are those of this version. Node takes them from the file,
//     so permissions that came since are gone until it starts again.
package configbackup

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"
	"unicode/utf16"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// maxFile is the largest file, which a request with a form around it just
// about cannot reach.
var maxFile int64 = 100 << 20

const shortest = 12 // letters of a new passphrase

// Register adds the routes.
func Register(k *api.Kit) {
	const path = "/api/v1/admin/config-backup"
	row := func(action string) *audit.Route {
		return &audit.Route{Category: "settings", Action: action, ResourceType: "configuration"}
	}
	k.Path(path+"/export", map[string]api.Route{"POST": {Do: operator(export), Audit: row("export")}})
	k.Path(path+"/import", map[string]api.Route{"POST": {Do: operator(restore), Audit: row("import")}})
	k.Path(path+"/inspect", map[string]api.Route{"POST": {Do: operator(inspect), NoAudit: "Opens an uploaded configuration backup and describes it, read-only"}})
}

// operator lets only a super admin of the provider in, and no API token: a file
// holds every credential.
func operator(do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.ProviderOnly(); err != nil {
			return err
		}
		g, err := c.Grants()
		if err != nil {
			return err
		}
		if !g.IsSuperAdmin() {
			return api.Refuse(http.StatusForbidden, "Forbidden")
		}
		return do(c)
	}
}

type data struct {
	Data any `json:"data"`
}

func refuse(status int, code string) error {
	return &api.Refusal{Status: status, Body: map[string]string{"error": code, "code": code}}
}

// fingerprint tells whether two installations have the same key, without
// telling the key. API tokens are only good under the key they were made with.
func fingerprint(pepper string) string {
	mac := hmac.New(sha256.New, []byte(pepper))
	mac.Write([]byte("proxcenter-config-backup/key-check"))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

// installation returns the id of this installation, nil when it has none.
func installation(ctx context.Context, k *api.Kit) (*string, error) {
	var id string
	err := k.DB.QueryRow(ctx, `SELECT id FROM install_identities ORDER BY created_at, id LIMIT 1`).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &id, err
}

func export(c *api.Call) error {
	in, err := loose.ReadOr(c.R.Body)
	passphrase := in.String("passphrase")
	if err != nil || len(utf16.Encode([]rune(passphrase))) < shortest {
		return refuse(http.StatusBadRequest, "passphrase-too-short")
	}
	now := time.Now().UTC()
	found, err := dump(c.Context(), c.Kit)
	if err != nil {
		return err
	}
	install, err := installation(c.Context(), c.Kit)
	if err != nil {
		return err
	}
	file, err := seal(map[string]any{"migration": found.migration, "tables": found.tables, "keyCheck": fingerprint(c.Keys.Pepper()), "sourceInstall": install}, passphrase, c.Version, now)
	if err != nil {
		return err
	}
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "export", Category: "settings", ResourceType: "configuration", Details: map[string]any{
		"tables": len(found.tables), "rows": found.rows, "secrets": found.secrets, "migration": found.migration}}); err != nil {
		return err
	}
	h := c.W.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Disposition", `attachment; filename="proxcenter-config-`+now.Format("20060102-150405")+`.json"`)
	h.Set("Cache-Control", "no-store")
	_, err = c.W.Write(file)
	return err
}

// upload reads the form and decrypts the file in it.
func upload(c *api.Call) (opened, error) {
	missing := refuse(http.StatusBadRequest, "missing-file")
	form, err := c.R.MultipartReader()
	if err != nil {
		return opened{}, missing
	}
	var file []byte
	var passphrase string
	seen := map[string]bool{}
	for {
		part, err := form.NextRawPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return opened{}, unreadable(err, missing)
		}
		name := part.FormName()
		if seen[name] || name != "file" && name != "passphrase" {
			continue
		}
		seen[name] = true
		content, err := io.ReadAll(io.LimitReader(part, maxFile+1))
		if err != nil {
			return opened{}, unreadable(err, missing)
		}
		// A file has a name. Neither can stand for the other.
		if named := part.FileName() != ""; name == "file" && named {
			file = content
		} else if name == "passphrase" && !named {
			passphrase = string(content)
		}
	}
	switch {
	case len(file) == 0:
		return opened{}, missing
	case int64(len(file)) > maxFile:
		return opened{}, refuse(http.StatusRequestEntityTooLarge, "file-too-large")
	case passphrase == "":
		return opened{}, refuse(http.StatusBadRequest, errPassword.Error())
	}
	o, err := open(file, passphrase)
	for _, known := range []error{errInvalid, errVersion, errPassword} {
		if errors.Is(err, known) {
			return o, refuse(http.StatusBadRequest, known.Error())
		}
	}
	if err == nil && !isBackup(o.payload) {
		err = refuse(http.StatusBadRequest, errInvalid.Error())
	}
	return o, err
}

func unreadable(err, missing error) error {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return refuse(http.StatusRequestEntityTooLarge, "file-too-large")
	}
	return missing
}

// isBackup reports whether a payload has tables with rows.
func isBackup(payload loose.Object) bool {
	all, ok := payload["tables"].(map[string]any)
	for _, t := range all {
		rows, isList := t.([]any)
		ok = ok && isList && !slices.ContainsFunc(rows, func(row any) bool { _, is := row.(map[string]any); return !is })
	}
	return ok
}

// describe adds what the envelope tells to an answer. A field that is not there
// stays out.
func (o opened) describe(out map[string]any) map[string]any {
	if o.createdAt != nil {
		out["createdAt"] = o.createdAt
	}
	if o.appVersion != nil {
		out["appVersion"] = o.appVersion
	}
	return out
}

func inspect(c *api.Call) error {
	o, err := upload(c)
	if err != nil {
		return err
	}
	all := o.payload["tables"].(map[string]any)
	present, err := existing(c.Context(), c.DB)
	if err != nil {
		return err
	}
	local, err := lastMigration(c.Context(), c.DB, present)
	if err != nil {
		return err
	}
	type count struct {
		Key  string `json:"key"`
		Rows int    `json:"rows"`
	}
	counts, known := []count{}, map[string]bool{}
	for _, s := range sections {
		n := count{Key: s.key}
		for _, t := range s.tables {
			rows, _ := all[t.name].([]any)
			n.Rows += len(rows)
			known[t.name] = present[t.name]
		}
		counts = append(counts, n)
	}
	return c.JSON(http.StatusOK, data{o.describe(map[string]any{
		"migration": o.payload["migration"], "compatibility": compatibility(o.payload["migration"], local), "sections": counts,
		"unknownTables": without(all, func(name string) bool { return known[name] }),
	})})
}

// without lists the tables of a file that are not known.
func without(all map[string]any, known func(string) bool) []string {
	out := []string{}
	for name := range all {
		if !known(name) {
			out = append(out, name)
		}
	}
	slices.SortFunc(out, loose.Compare)
	return out
}

// compatibility compares the last migrations, whose names start with a date.
func compatibility(file any, local *string) string {
	text, isText := file.(string)
	switch {
	case !loose.Truthy(file) || local == nil:
		return "unknown"
	case text == *local:
		return "same"
	case isText && text < *local:
		return "older"
	default:
		return "newer"
	}
}

func restore(c *api.Call) error {
	o, err := upload(c)
	if err != nil {
		return err
	}
	all := o.payload["tables"].(map[string]any)
	// The person may be gone once the users are replaced.
	author := audit.Entry{UserID: c.Caller.UserID, Email: c.Caller.Email}
	sealed, secrets, err := sealSecrets(all, c.Keys.Encrypt)
	if err != nil {
		return err
	}
	all = sealed.(map[string]any)
	tokens, _ := all["api_tokens"].([]any)

	// A restore goes on when the caller leaves, but not forever.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Context()), 2*time.Minute)
	defer cancel()
	local, err := installation(ctx, c.Kit)
	if err != nil {
		return err
	}
	source := o.payload["sourceInstall"]
	result := map[string]any{
		"secrets":          secrets,
		"apiTokensInvalid": len(tokens) > 0 && o.payload["keyCheck"] != fingerprint(c.Keys.Pepper()),
		"otherInstall":     loose.Truthy(source) && local != nil && source != *local,
	}
	if err := pgx.BeginFunc(ctx, c.DB, func(tx pgx.Tx) error {
		present, err := existing(ctx, tx)
		if err != nil {
			return err
		}
		last, err := lastMigration(ctx, tx, present)
		if err != nil {
			return err
		}
		// A newer version may mean something else by its rows.
		if compatibility(o.payload["migration"], last) == "newer" {
			return refuse(http.StatusConflict, "newer-schema")
		}
		r := replacement{tx: tx, present: present, file: all}
		if err := r.run(ctx); err != nil {
			return err
		}
		result["tables"], result["rows"] = len(r.order), r.rows
		result["skippedTables"] = without(all, func(name string) bool { return slices.Contains(r.order, name) })
		row := author
		row.Action, row.Category, row.ResourceType = "import", "settings", "configuration"
		row.Details = o.describe(map[string]any{})
		for k, v := range result {
			row.Details[k] = v
		}
		_, err = c.Audit.RecordTx(ctx, tx, row)
		return err
	}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{result})
}

// encode writes rows for PostgreSQL.
func encode(rows []any) (string, error) {
	text, err := json.Marshal(rows)
	return string(text), err
}
