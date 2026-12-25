package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strconv"
)

// Wall names the firewall of a cluster, of one of its nodes, or of a guest. Or
// it names a security group, which has only rules.
type Wall struct {
	Cluster, Node string
	Guest         *Ref
	Group         string
}

func (w Wall) scope() map[string]any {
	switch {
	case w.Guest != nil:
		return map[string]any{"kind": "guest", "node": w.Guest.Node, "vmType": w.Guest.Kind, "vmid": w.Guest.VMID}
	case w.Node != "":
		return map[string]any{"kind": "host", "node": w.Node}
	}
	return map[string]any{"kind": "cluster"}
}

// key is the name the server gives the scope.
func (w Wall) key() string {
	switch {
	case w.Guest != nil:
		return fmt.Sprintf("guest:%s/%d", w.Guest.Kind, w.Guest.VMID)
	case w.Node != "":
		return "host:" + w.Node
	}
	return "cluster"
}

func (w Wall) path() string {
	switch {
	case w.Guest != nil:
		return fmt.Sprintf("/api/v1/firewall/vms/%s/%s/%s/%d", url.PathEscape(w.Cluster), url.PathEscape(w.Guest.Node), w.Guest.Kind, w.Guest.VMID)
	case w.Node != "":
		return "/api/v1/firewall/nodes/" + url.PathEscape(w.Cluster) + "/" + url.PathEscape(w.Node)
	}
	return "/api/v1/firewall/cluster/" + url.PathEscape(w.Cluster)
}

// Loose is a text that may come as a number.
type Loose string

func (l *Loose) UnmarshalJSON(raw []byte) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	switch v := v.(type) {
	case nil:
	case float64:
		*l = Loose(strconv.FormatFloat(v, 'f', -1, 64))
	default:
		*l = Loose(fmt.Sprint(v))
	}
	return nil
}

// WallOptions are the switches of a firewall, by the names of Proxmox, such as
// "enable" or "policy_in". One that is not there has the usual value.
type WallOptions map[string]Loose

// Rule is one rule of a firewall.
type Rule struct {
	Pos     int    `json:"pos"`
	Type    string `json:"type"`   // in, out or group
	Action  string `json:"action"` // ACCEPT, DROP or REJECT, or the name of a group
	On      Loose  `json:"enable"`
	Source  string `json:"source"`
	Dest    string `json:"dest"`
	Proto   Loose  `json:"proto"`
	Ports   Loose  `json:"dport"`
	From    Loose  `json:"sport"`
	Macro   string `json:"macro"`
	Card    string `json:"iface"`
	Log     string `json:"log"` // a level, or "" for none
	Comment string `json:"comment"`
	Digest  string `json:"digest"` // of the whole list
}

// Fields are the fields a user can set.
func (r Rule) Fields() map[string]any {
	out := map[string]any{"type": r.Type, "action": r.Action, "enable": 0, "source": r.Source, "dest": r.Dest, "proto": string(r.Proto), "dport": string(r.Ports), "sport": string(r.From), "macro": r.Macro, "iface": r.Card, "log": r.Log, "comment": r.Comment}
	if r.On == "1" {
		out["enable"] = 1
	}
	return out
}

// With returns the rule with other fields, named as Proxmox does.
func (r Rule) With(fields map[string]any) Rule {
	raw, _ := json.Marshal(fields)
	_ = json.Unmarshal(raw, &r)
	return r
}

// Changes returns the fields that are other than those of the rule. The way and
// the action always go together.
func (r Rule) Changes(fields map[string]any) map[string]any {
	out, was := map[string]any{}, r.Fields()
	for name, v := range fields {
		if was[name] != v {
			out[name] = v
		}
	}
	if _, way := out["type"]; way || out["action"] != nil {
		out["type"], out["action"] = fields["type"], fields["action"]
	}
	return out
}

// expect is what the server compares, so that a change never hits another rule.
func (r Rule) expect() map[string]any {
	return map[string]any{"type": r.Type, "action": r.Action, "source": r.Source, "dest": r.Dest, "proto": string(r.Proto), "dport": string(r.Ports), "comment": r.Comment}
}

// WallOptions reads the switches of a firewall.
func (c *Client) WallOptions(ctx context.Context, w Wall) (WallOptions, error) {
	return Get[WallOptions](ctx, c, w.path()+"?type=options")
}

// Rules lists the rules of a firewall in their order.
func (c *Client) Rules(ctx context.Context, w Wall) ([]Rule, error) {
	if w.Group != "" {
		all, err := c.Groups(ctx, w.Cluster)
		for _, g := range all {
			if g.Name == w.Group {
				return g.Rules, nil
			}
		}
		return nil, err
	}
	return Get[[]Rule](ctx, c, w.path()+"?type=rules")
}

// publish sends one change. The server refuses it when the list is no longer
// the one the user looked at.
func (c *Client) publish(ctx context.Context, w Wall, digest string, op map[string]any) error {
	op["scope"] = w.scope()
	body := map[string]any{"ops": []any{op}}
	if digest != "" {
		body["digests"] = map[string]string{w.key(): digest}
	}
	_, err := Send[struct{}](ctx, c, http.MethodPost, "/api/v1/firewall/publish/"+url.PathEscape(w.Cluster), body)
	var e *Error
	if errors.As(err, &e) {
		var said struct {
			Failed struct {
				Message string `json:"message"`
			} `json:"failed"`
		}
		if json.Unmarshal(e.Body, &said) == nil && said.Failed.Message != "" {
			e.Message = said.Failed.Message
		}
	}
	return err
}

// AddRule adds a rule at a position. digest is that of the list it was made on.
func (c *Client) AddRule(ctx context.Context, w Wall, at int, r Rule, digest string) error {
	if w.Group != "" {
		fields := r.Fields()
		fields["pos"] = at
		return c.onGroup(ctx, w, http.MethodPost, "", fields)
	}
	return c.publish(ctx, w, digest, map[string]any{"kind": "rule.add", "index": at, "rule": r.Fields()})
}

// ChangeRule changes some fields of a rule.
func (c *Client) ChangeRule(ctx context.Context, w Wall, was Rule, patch map[string]any) error {
	if w.Group != "" {
		fields := map[string]any{"digest": was.Digest}
		maps.Copy(fields, patch)
		return c.onGroup(ctx, w, http.MethodPut, strconv.Itoa(was.Pos), fields)
	}
	return c.publish(ctx, w, was.Digest, map[string]any{"kind": "rule.edit", "pos": was.Pos, "expect": was.expect(), "patch": patch})
}

// MoveRule moves a rule to another position.
func (c *Client) MoveRule(ctx context.Context, w Wall, r Rule, to int) error {
	if w.Group != "" {
		if to > r.Pos { // Proxmox puts it before the rule that is there
			to++
		}
		return c.onGroup(ctx, w, http.MethodPut, strconv.Itoa(r.Pos), map[string]any{"moveto": to, "digest": r.Digest})
	}
	return c.publish(ctx, w, r.Digest, map[string]any{"kind": "rule.move", "pos": r.Pos, "expect": r.expect(), "to": to})
}

// DeleteRule deletes a rule.
func (c *Client) DeleteRule(ctx context.Context, w Wall, r Rule) error {
	if w.Group != "" {
		return c.onGroup(ctx, w, http.MethodDelete, strconv.Itoa(r.Pos)+"?"+url.Values{"digest": {r.Digest}}.Encode(), nil)
	}
	return c.publish(ctx, w, r.Digest, map[string]any{"kind": "rule.delete", "pos": r.Pos, "expect": r.expect()})
}

// SetWall changes the switches of a firewall. For a guest, on also covers its
// network cards.
func (c *Client) SetWall(ctx context.Context, w Wall, options map[string]any) error {
	if on, given := options["enable"]; given && len(options) == 1 && on == 1 && w.Guest != nil {
		return c.publish(ctx, w, "", map[string]any{"kind": "guest.enable"})
	}
	return c.publish(ctx, w, "", map[string]any{"kind": "options.set", "options": options})
}

func (c *Client) onGroup(ctx context.Context, w Wall, method, rule string, body map[string]any) error {
	path := wallPart("groups", w.Cluster) + "/" + url.PathEscape(w.Group) + "/rules"
	if rule != "" {
		path += "/" + rule
	}
	if method == http.MethodDelete { // which takes no body
		_, err := Send[struct{}](ctx, c, method, path, nil)
		return err
	}
	_, err := Send[struct{}](ctx, c, method, path, body)
	return err
}
