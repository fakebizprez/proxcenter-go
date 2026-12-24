package guests

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// The notes of a guest are its description in Proxmox. They can hold one
// encrypted block, inside an HTML comment, which only the browser can open:
//
//	<!-- pxc-secure:v1:fingerprint:salt:iterations:nonce:ciphertext -->
var (
	secureBlock = regexp.MustCompile(`<!-- pxc-secure:v1:([0-9a-f]{16}):[A-Za-z0-9_-]{22}:([0-9]{6,8}):[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]+ -->`)
	conflict    = regexp.MustCompile(`(?i)detected modified configuration`)
)

const maxDescription = 8192 // in UTF-16 units, as Node counts it

// fingerprint returns the name of the key a block was sealed with. ok is false
// when text is not exactly one valid block.
func fingerprint(text string) (print string, ok bool) {
	m := secureBlock.FindStringSubmatch(text)
	if m == nil || m[0] != text {
		return "", false
	}
	iterations, _ := strconv.Atoi(m[2])
	return m[1], iterations >= 100_000 && iterations <= 10_000_000
}

// space is what JavaScript trims.
func space(r rune) bool { return unicode.IsSpace(r) && r != 0x85 || r == 0xFEFF }

// splitNotes takes the first valid block out of a description. One that is not
// valid stays in the notes, so that nobody loses it unseen.
func splitNotes(description string) (notes string, block *string) {
	for _, at := range secureBlock.FindAllStringIndex(description, -1) {
		found := description[at[0]:at[1]]
		if _, ok := fingerprint(found); !ok {
			continue
		}
		before, after := strings.TrimRightFunc(description[:at[0]], space), strings.TrimLeftFunc(description[at[1]:], space)
		if before != "" && after != "" {
			before += "\n\n"
		}
		return before + after, &found
	}
	return description, nil
}

func joinNotes(notes string, block *string) string {
	if block == nil {
		return notes
	}
	if notes = strings.TrimRightFunc(notes, space); notes != "" {
		notes += "\n\n"
	}
	return notes + *block
}

// maySeal checks the right to the block. A token has no passphrase, so it could
// only destroy it.
func (g guest) maySeal(c *api.Call) error {
	const permission = "vm.notes.secure"
	if c.Caller.Kind != principal.Session {
		return api.Refuse(http.StatusForbidden, "Permission denied: "+permission)
	}
	return c.Can(permission, g.resource())
}

// readNotes answers GET notes.
func readNotes(c *api.Call) error {
	g, err := fromKey(c)
	if err != nil {
		return err
	}
	if err := c.Can("vm.view", g.resource()); err != nil {
		return err
	}
	conn, err := g.openKeyed(c)
	if err != nil {
		return err
	}
	config, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/config"))
	if err != nil {
		return err
	}
	var data struct {
		Content       string  `json:"content"`
		HasSecret     bool    `json:"hasSecret"`
		Secret        *string `json:"secret"`
		SecureAllowed bool    `json:"secureAllowed"`
	}
	data.Content, data.Secret = splitNotes(loose.Text(config["description"]))
	data.HasSecret = data.Secret != nil
	var refused *api.Refusal
	switch err := g.maySeal(c); {
	case err == nil:
		data.SecureAllowed = true
	case errors.As(err, &refused):
		data.Secret = nil
	default:
		return err
	}
	return c.JSON(http.StatusOK, body(data))
}

// writeNotes answers PUT notes. What the body leaves out stays as it is, and a
// null secret removes the block.
func writeNotes(c *api.Call) error {
	g, err := fromKey(c)
	if err != nil {
		return err
	}
	if err := c.Can("vm.config", g.resource()); err != nil {
		return err
	}
	in, err := read(c)
	if err != nil {
		return err
	}
	notes, isText := in["content"].(string)
	secret, sealed := in["secret"].(string)
	print, valid := fingerprint(secret)
	switch {
	case in.Has("content") && !isText || !in.Has("content") && !in.Has("secret"):
		return api.Refuse(http.StatusBadRequest, "Content must be a string")
	case secureBlock.MatchString(notes):
		return api.Refuse(http.StatusBadRequest, "Public notes cannot carry a secure block")
	case in["secret"] != nil && !valid:
		return api.Refuse(http.StatusBadRequest, "Invalid secure block")
	}
	if in.Has("secret") {
		if err := g.maySeal(c); err != nil {
			return err
		}
	}
	if sealed {
		// A browser that was unlocked before the passphrase changed still
		// seals with the old key.
		var proof string
		err := c.DB.QueryRow(c.Context(), `SELECT proof_hash FROM secure_notes_keys WHERE tenant_id = $1`, c.Caller.Tenant).Scan(&proof)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if !strings.HasPrefix(proof, print) {
			return api.Refuse(http.StatusConflict, "key_changed")
		}
	}
	conn, err := g.openKeyed(c)
	if err != nil {
		return err
	}
	now, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/config"))
	if err != nil {
		return err
	}
	onGuest, block := splitNotes(loose.Text(now["description"]))
	if !in.Has("content") {
		notes = onGuest
	}
	if in.Has("secret") {
		if block = nil; sealed {
			block = &secret
		}
	}
	description := joinNotes(notes, block)
	if n := len(utf16.Encode([]rune(description))); n > maxDescription {
		return &api.Refusal{Status: http.StatusBadRequest, Body: map[string]any{"error": "too_long", "max": maxDescription, "length": n}}
	}
	form := proxmox.Form{{"description", description}}
	if digest, _ := now["digest"].(string); digest != "" {
		form.Add("digest", digest) // refuses to undo a change made meanwhile
	}
	if _, err := change(c, conn, http.MethodPut, g.path("/config"), form); err != nil {
		var status *proxmox.StatusError
		if errors.As(err, &status) && conflict.MatchString(status.Message) {
			return api.Refuse(http.StatusConflict, "conflict")
		}
		return err
	}
	written, _ := splitNotes(description)
	return c.JSON(http.StatusOK, body(struct {
		Success bool   `json:"success"`
		Content string `json:"content"`
	}{true, written}))
}

// read reads a JSON body for a route that answers 500 to a bad one.
func read(c *api.Call) (loose.Object, error) {
	in, err := loose.Read(c.R.Body)
	if errors.Is(err, loose.ErrSyntax) || errors.Is(err, loose.ErrNull) {
		return nil, api.Refuse(http.StatusInternalServerError, strings.ToUpper(err.Error()[:1])+err.Error()[1:])
	}
	return in, err
}
