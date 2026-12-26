package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// This file has the loop that zones, walls and public addresses change a
// firewall with. What to do next is worked out anew from what Proxmox shows, so
// work that stopped anywhere goes on from there.

// Settling is how long a change with a lost answer may still go on in Proxmox
// before its result is looked at.
const Settling = 3 * time.Second

const maxChanges = 5000 // of one call of Change

// Write is one change in Proxmox.
type Write struct {
	Method, Path string
	Form         proxmox.Form
}

func (w Write) key() string { return w.Method + " " + w.Path + " " + w.Form.Encode() }

// Post and Put make a change that sends fields. digest is that of the list the
// change was worked out from, or "": then Proxmox refuses it when somebody else
// has changed that list since.
func Post(path string, form proxmox.Form, digest string) *Write {
	return &Write{"POST", path, withDigest(form, digest)}
}

func Put(path string, form proxmox.Form, digest string) *Write {
	return &Write{"PUT", path, withDigest(form, digest)}
}

// Delete makes a change that deletes something.
func Delete(path, digest string) *Write {
	if digest != "" {
		path += "?digest=" + proxmox.Escape(digest)
	}
	return &Write{Method: "DELETE", Path: path}
}

// Change makes one change after another until next has none. It looks again after
// each. One that got no answer is never sent again, whatever happened in between,
// because Proxmox may still do it: a rule would then be there twice. One that did
// nothing is not sent again either.
func Change(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, settle time.Duration, next func(context.Context) (*Write, error)) error {
	last, clashes := "", 0
	lost := map[string]error{}
	for range maxChanges {
		w, err := next(ctx)
		if err != nil {
			return err
		}
		if w == nil {
			return nil
		}
		if err := lost[w.key()]; err != nil {
			return fmt.Errorf("Proxmox gave no answer to a change, and has not done it: %w", err)
		}
		if w.key() == last {
			return errors.New("Proxmox said yes to a change, and has not done it")
		}
		q := proxmox.Request{Method: w.Method, Path: w.Path}
		if w.Form != nil {
			q.Body = w.Form
		}
		_, err = p.PVE(ctx, conn, q)
		last = w.key()
		switch {
		case err == nil:
			clashes = 0
		case proxmox.MaybeDone(err):
			lost[last] = err
			select {
			case <-time.After(settle):
			case <-ctx.Done():
				return ctx.Err()
			}
		case isClash(err) && clashes < 5:
			// Somebody else changed the list. Look at it as it is now.
			clashes++
			last = ""
		default:
			return err
		}
	}
	return errors.New("this step does not come to an end")
}

// SameComment reports whether two comments are one for Proxmox. It keeps a rule as a line
// of bytes, and takes from its end what Perl holds for a blank. The byte A0 is one, and
// letters such as “à” end with it. What is left of the letter becomes U+FFFD.
func SameComment(a, b string) bool { return kept(a) == kept(b) }

func kept(comment string) string {
	end := len(comment)
	for end > 0 && strings.IndexByte(" \t\xA0", comment[end-1]) >= 0 {
		end--
	}
	return strings.TrimSpace(strings.ToValidUTF8(comment[:end], "\uFFFD"))
}

func isClash(err error) bool {
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "detected modified configuration") || strings.Contains(text, "file changed by other user")
}

// Said is what Proxmox says about a failure, without the call and the JSON.
func Said(err error) string {
	text := strings.TrimSpace(err.Error())
	var e *proxmox.StatusError
	if i := strings.Index(text, "{"); i >= 0 && errors.As(err, &e) {
		var body struct {
			Message string            `json:"message"`
			Errors  map[string]string `json:"errors"`
		}
		if json.Unmarshal([]byte(text[i:]), &body) == nil {
			out := []string{strings.TrimSpace(body.Message)}
			for _, field := range slices.Sorted(maps.Keys(body.Errors)) {
				out = append(out, field+": "+strings.TrimSpace(body.Errors[field]))
			}
			if words := strings.TrimSpace(strings.Join(out, " ")); words != "" {
				return "Proxmox says: " + words
			}
		}
	}
	return text
}
