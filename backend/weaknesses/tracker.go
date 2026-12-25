package weaknesses

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	trackerURL   = "https://security-tracker.debian.org/tracker/data/json"
	longestList  = 10 * time.Minute
	largestList  = 1 << 30
	describeWith = 240 // letters of a description that are kept
)

// entry is what Debian says about one weakness in one source package.
type entry struct {
	Description string `json:"description"`
	Releases    map[string]struct {
		Status string `json:"status"` // resolved, open or undetermined
		Fixed  string `json:"fixed_version"`
		Urge   string `json:"urgency"`
		NoDSA  string `json:"nodsa"`
	} `json:"releases"`
}

// download reads Debian's list and keeps only the source packages that are
// wanted. The list is large, so it is never in memory as a whole.
func download(ctx context.Context, address string, wanted map[string]bool) (map[string]map[string]entry, error) {
	ctx, stop := context.WithTimeout(ctx, longestList)
	defer stop()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Accept", "application/json")
	client := http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true}}
	defer client.CloseIdleConnections()
	res, err := client.Do(r)
	if err != nil {
		return nil, fmt.Errorf("get Debian's list: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("get Debian's list: it answered %d", res.StatusCode)
	}
	return parse(io.LimitReader(res.Body, largestList), wanted)
}

func parse(from io.Reader, wanted map[string]bool) (map[string]map[string]entry, error) {
	d := json.NewDecoder(from)
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("Debian's list is not what it was")
	}
	out := map[string]map[string]entry{}
	all := 0
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, fmt.Errorf("read Debian's list: %w", err)
		}
		name, _ := t.(string)
		all++
		if !wanted[name] {
			var skip json.RawMessage
			if err := d.Decode(&skip); err != nil {
				return nil, fmt.Errorf("read Debian's list: %w", err)
			}
			continue
		}
		var one map[string]entry
		if err := d.Decode(&one); err != nil {
			return nil, fmt.Errorf("read Debian's list: %w", err)
		}
		out[name] = one
	}
	if _, err := d.Token(); err != nil { // the list may be cut off
		return nil, fmt.Errorf("read Debian's list: %w", err)
	}
	if all == 0 {
		return nil, errors.New("Debian's list is empty")
	}
	return out, nil
}

// weakness is one that a node has.
type weakness struct {
	ID          string   `json:"id"`
	Source      string   `json:"source"`
	Packages    []string `json:"packages"`
	Installed   string   `json:"installed"`
	Fixed       string   `json:"fixed"`   // empty while there is no fix
	Urgency     string   `json:"urgency"` // high, medium, low, or empty when Debian says none
	Note        string   `json:"note"`    // why Debian does not hurry
	Description string   `json:"description"`
}

// source is an installed source package.
type source struct {
	version  string
	packages []string
}

// ownBuild tells versions that Proxmox built, which Debian cannot judge.
func ownBuild(version string) bool {
	return strings.Contains(version, "pve") || strings.Contains(version, "pmx")
}

// judge lists the weaknesses of installed packages. unjudged counts the
// packages that Debian's list says nothing about because Proxmox built them.
func judge(release string, installed map[string]source, list map[string]map[string]entry) (found []weakness, unjudged int) {
	for name, s := range installed {
		if ownBuild(s.version) || list[name] == nil && (strings.HasPrefix(name, "pve-") || strings.HasPrefix(name, "proxmox-")) {
			unjudged += len(s.packages)
			continue
		}
		for id, e := range list[name] {
			r, there := e.Releases[release]
			urge := strings.TrimRight(r.Urge, "*")
			if !there || urge == "unimportant" || r.Status == "undetermined" || r.Status == "resolved" && (r.Fixed == "0" || r.Fixed == "" || compare(s.version, r.Fixed) >= 0) {
				continue
			}
			w := weakness{ID: id, Source: name, Packages: s.packages, Installed: s.version, Note: r.NoDSA, Description: short(e.Description)}
			if r.Status == "resolved" {
				w.Fixed = r.Fixed
			}
			if urge == "high" || urge == "medium" || urge == "low" {
				w.Urgency = urge
			}
			found = append(found, w)
		}
	}
	return found, unjudged
}

func short(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	if utf8.RuneCountInString(text) <= describeWith {
		return text
	}
	return string([]rune(text)[:describeWith-1]) + "…"
}

// listed is what a node printed for nodessh.PackagesCommand.
type listed struct {
	host, release string
	sources       map[string]source
	packages      int
}

func readPackages(output string) (listed, error) {
	lines := strings.Split(strings.ReplaceAll(output, "\r", ""), "\n")
	if len(lines) < 3 {
		return listed{}, errors.New("the node did not list its packages")
	}
	out := listed{host: strings.TrimSpace(lines[0]), release: strings.TrimSpace(lines[1]), sources: map[string]source{}}
	for _, line := range lines[2:] {
		f := strings.Split(line, "|")
		if len(f) != 4 || !strings.HasPrefix(f[0], "ii") && !strings.HasPrefix(f[0], "hi") {
			continue
		}
		out.packages++
		s := out.sources[f[2]]
		// Two versions of one source are rare. The older one is judged.
		if s.version == "" || compare(f[3], s.version) < 0 {
			s.version = f[3]
		}
		s.packages = append(s.packages, f[1])
		out.sources[f[2]] = s
	}
	if out.release == "" || out.packages == 0 {
		return listed{}, errors.New("the node did not list its packages")
	}
	return out, nil
}
