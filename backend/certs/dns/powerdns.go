package dns

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// powerDNS is a server of PowerDNS. It replaces all values of a name at once,
// so each change reads them first.
type powerDNS struct {
	api
	server string
	zones  map[string]string // id by name
}

var oldRoot = regexp.MustCompile(`/api(/v1)?$`)

func openPowerDNS(c map[string]string, client *http.Client) (server, error) {
	root, err := apiRoot("PowerDNS", c["apiUrl"])
	if err != nil {
		return nil, err
	}
	name := cmp.Or(c["serverId"], "localhost")
	root.Path = oldRoot.ReplaceAllString(root.Path, "")
	base := root.String() + "/api/v1/servers/" + url.PathEscape(name) + "/zones/"
	header := http.Header{"X-Api-Key": {c["apiKey"]}, "Content-Type": {"application/json"}}
	return &powerDNS{api{"PowerDNS", base, header, client}, name, map[string]string{}}, nil
}

func (p *powerDNS) zone(ctx context.Context, name string) (string, error) {
	for _, zone := range candidates(name) {
		if id := p.zones[zone]; id != "" {
			return id, nil
		}
		var found struct{ ID string }
		// Older servers answer 422 for a zone they do not know.
		status, err := p.send(ctx, http.MethodGet, url.PathEscape(zone+".")+"?rrsets=false", nil, &found, http.StatusNotFound, http.StatusUnprocessableEntity)
		if err != nil {
			return "", err
		}
		if status == http.StatusOK {
			p.zones[zone] = cmp.Or(found.ID, zone+".")
			return p.zones[zone], nil
		}
	}
	return "", fmt.Errorf("PowerDNS: no zone on server %q for %s", p.server, name)
}

type pdnsRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

type pdnsSet struct {
	Name    string       `json:"name"`
	Type    string       `json:"type"`
	TTL     int          `json:"ttl,omitempty"`
	Change  string       `json:"changetype"`
	Records []pdnsRecord `json:"records,omitempty"`
}

// read returns the zone and the values of a name.
func (p *powerDNS) read(ctx context.Context, name string) (zone string, set pdnsSet, err error) {
	set = pdnsSet{Name: strings.ToLower(name) + ".", Type: "TXT", TTL: 60, Change: "REPLACE"}
	if zone, err = p.zone(ctx, name); err != nil {
		return "", set, err
	}
	var found struct{ RRSets []pdnsSet }
	if _, err = p.send(ctx, http.MethodGet, url.PathEscape(zone)+"?rrset_name="+url.QueryEscape(set.Name)+"&rrset_type=TXT", nil, &found); err != nil {
		return "", set, err
	}
	// An older server ignores the filter and returns the whole zone.
	for _, other := range found.RRSets {
		if other.Type == "TXT" && strings.EqualFold(other.Name, set.Name) {
			set.TTL, set.Records = cmp.Or(other.TTL, set.TTL), other.Records
			break
		}
	}
	return zone, set, nil
}

func (p *powerDNS) write(ctx context.Context, zone string, set pdnsSet) error {
	_, err := p.send(ctx, http.MethodPatch, url.PathEscape(zone), map[string]any{"rrsets": []pdnsSet{set}}, nil)
	return err
}

func (p *powerDNS) add(ctx context.Context, name, value string) error {
	zone, set, err := p.read(ctx, name)
	if err != nil || slices.ContainsFunc(set.Records, func(r pdnsRecord) bool { return unquote(r.Content) == value }) {
		return err
	}
	set.Records = append(set.Records, pdnsRecord{Content: quote(value)})
	return p.write(ctx, zone, set)
}

func (p *powerDNS) remove(ctx context.Context, name, value string) error {
	zone, set, err := p.read(ctx, name)
	if err != nil {
		return err
	}
	rest := slices.DeleteFunc(slices.Clone(set.Records), func(r pdnsRecord) bool { return unquote(r.Content) == value })
	if len(rest) == len(set.Records) {
		return nil
	}
	if set.Records = rest; len(rest) == 0 {
		set.Change, set.TTL = "DELETE", 0
	}
	return p.write(ctx, zone, set)
}

func (p *powerDNS) check(ctx context.Context, name string) error {
	_, _, err := p.read(ctx, name)
	return err
}

func quote(value string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
}

var (
	between = regexp.MustCompile(`"\s+"`)
	escaped = regexp.MustCompile(`\\(["\\])`)
)

// unquote reads a value, which can come as several texts in quotes.
func unquote(value string) string {
	value = strings.TrimSpace(value)
	if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
		return value
	}
	return escaped.ReplaceAllString(between.ReplaceAllString(value[1:len(value)-1], ""), "$1")
}
