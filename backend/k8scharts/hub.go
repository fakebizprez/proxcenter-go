package k8scharts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/fakebizprez/proxcenter-go/backend/outside"
)

const (
	hub         = "https://artifacthub.io/api/v1"
	pageSize    = 20
	hubAnswer   = 8 << 20
	largeChart  = 20 << 20
	longestText = 200_000
)

// What names of the catalogue look like.
var (
	namePattern    = regexp.MustCompile(`^(?i)[a-z0-9][a-z0-9._-]{0,99}$`)
	versionPattern = regexp.MustCompile(`^[0-9A-Za-z.+_-]{1,64}$`)
)

// Source is where a chart comes from: a repository on Artifact Hub and the name
// of the chart. It is never an address, which only the catalogue gives.
type Source struct {
	Type  string `json:"type"`
	Repo  string `json:"repo"`
	Chart string `json:"chart"`
}

func (s Source) valid() bool {
	return s.Type == "artifacthub" && namePattern.MatchString(s.Repo) && namePattern.MatchString(s.Chart)
}

// found is a chart in the answer to a search.
type found struct {
	Repo        string `json:"repo"`
	Publisher   string `json:"publisher"`
	Chart       string `json:"chart"`
	Version     string `json:"version"`
	AppVersion  string `json:"appVersion"`
	Description string `json:"description"`
	Stars       int    `json:"stars"`
	Official    bool   `json:"official"`
	Verified    bool   `json:"verified"`
	Deprecated  bool   `json:"deprecated"`
}

type hubRepository struct {
	Name, URL    string
	Official     bool
	Organization string `json:"organization_display_name"`
	User         string `json:"user_alias"`
	Verified     bool   `json:"verified_publisher"`
}

func (r hubRepository) publisher() string {
	if r.Organization != "" {
		return r.Organization
	}
	return r.User
}

type hubPackage struct {
	Name, Version, Description string
	AppVersion                 string `json:"app_version"`
	Stars                      int
	Official, Deprecated       bool
	Repository                 hubRepository
	Readme                     string
	URL                        string `json:"content_url"`
	Digest                     string
	Home                       string `json:"home_url"`
	Versions                   []struct {
		Version    string `json:"version"`
		AppVersion string `json:"app_version"`
		Prerelease bool   `json:"prerelease"`
		At         int64  `json:"ts"`
	} `json:"available_versions"`
	Images []struct {
		Image string `json:"image"`
	} `json:"containers_images"`
}

// Errors of the catalogue, as the client words them.
var (
	errNoChart = errors.New("chart_not_found")
	errHub     = errors.New("catalog_unavailable")
	errChanged = errors.New("digest_mismatch")
)

func (h *helm) hub(ctx context.Context, path string, to any) (http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	raw, header, err := h.web.Get(ctx, hub+path, http.Header{"Accept": {"application/json"}}, hubAnswer)
	var status *outside.StatusError
	if errors.As(err, &status) && status.Status == http.StatusNotFound {
		return nil, errNoChart
	}
	if err == nil {
		err = json.Unmarshal(raw, to)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errHub, err)
	}
	return header, nil
}

func (h *helm) search(ctx context.Context, text string, page int, official, verified bool) (all []found, total int, err error) {
	q := url.Values{"kind": {"0"}, "ts_query_web": {text}, "limit": {strconv.Itoa(pageSize)}, "offset": {strconv.Itoa((page - 1) * pageSize)}, "sort": {"relevance"}}
	if official {
		q.Set("official", "true")
	}
	if verified {
		q.Set("verified_publisher", "true")
	}
	var answer struct{ Packages []hubPackage }
	header, err := h.hub(ctx, "/packages/search?"+q.Encode(), &answer)
	if err != nil {
		return nil, 0, err
	}
	all = []found{}
	for _, p := range answer.Packages {
		if (Source{"artifacthub", p.Repository.Name, p.Name}).valid() {
			all = append(all, found{p.Repository.Name, p.Repository.publisher(), p.Name, p.Version, p.AppVersion, cut(p.Description, 500), p.Stars, p.Official || p.Repository.Official, p.Repository.Verified, p.Deprecated})
		}
	}
	total, _ = strconv.Atoi(header.Get("Pagination-Total-Count"))
	return all, max(total, len(all)), nil
}

func cut(text string, n int) string {
	if len(text) > n {
		return strings.ToValidUTF8(text[:n], "") + "…"
	}
	return text
}

// about reads what the catalogue knows about a chart. Without a version, it is
// about the newest one.
func (h *helm) about(ctx context.Context, s Source, version string) (*hubPackage, error) {
	path := "/packages/helm/" + url.PathEscape(s.Repo) + "/" + url.PathEscape(s.Chart)
	if version != "" {
		path += "/" + url.PathEscape(version)
	}
	p := &hubPackage{}
	if _, err := h.hub(ctx, path, p); err != nil {
		return nil, err
	}
	if version != "" && p.Version != version {
		return nil, errNoChart
	}
	return p, nil
}

// download fetches the archive of a chart, and returns it with its digest. What
// the catalogue or the repository says about the digest must be true.
func (h *helm) download(ctx context.Context, s Source, version string) (archive []byte, digest string, p *hubPackage, err error) {
	if p, err = h.about(ctx, s, version); err != nil {
		return nil, "", nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	address, promised := p.URL, p.Digest
	if address == "" && !strings.HasPrefix(p.Repository.URL, "oci://") {
		if address, promised, err = h.index(ctx, p.Repository.URL, s.Chart, p.Version); err != nil {
			return nil, "", nil, err
		}
	}
	if from, ok := strings.CutPrefix(p.Repository.URL, "oci://"); ok && !strings.HasPrefix(address, "https://") {
		archive, err = h.pull(ctx, from, p.Version)
	} else {
		archive, _, err = h.web.Get(ctx, address, nil, largeChart)
	}
	if err != nil {
		return nil, "", nil, fmt.Errorf("%w: %w", errHub, err)
	}
	sum := sha256.Sum256(archive)
	digest = hex.EncodeToString(sum[:])
	if promised = strings.TrimPrefix(promised, "sha256:"); promised != "" && !strings.EqualFold(promised, digest) {
		return nil, "", nil, errChanged
	}
	return archive, "sha256:" + digest, p, nil
}

// index looks a chart up in the index of its repository, for a catalogue that
// does not say where the archive is.
func (h *helm) index(ctx context.Context, repository, chart, version string) (address, digest string, err error) {
	raw, _, err := h.web.Get(ctx, strings.TrimSuffix(repository, "/")+"/index.yaml", nil, 40<<20)
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", errHub, err)
	}
	var index struct {
		Entries map[string][]struct {
			Version string
			URLs    []string `yaml:"urls"`
			Digest  string
		}
	}
	if err := yaml.Unmarshal(raw, &index); err != nil {
		return "", "", fmt.Errorf("%w: the index of the repository cannot be read", errHub)
	}
	for _, e := range index.Entries[chart] {
		if e.Version != version || len(e.URLs) == 0 {
			continue
		}
		base, err := url.Parse(strings.TrimSuffix(repository, "/") + "/")
		if err != nil {
			return "", "", errHub
		}
		at, err := base.Parse(e.URLs[0])
		if err != nil {
			return "", "", errHub
		}
		return at.String(), e.Digest, nil
	}
	return "", "", errNoChart
}

var (
	registryPlace = regexp.MustCompile(`^([a-zA-Z0-9.-]+(?::\d{1,5})?)/([a-z0-9][a-z0-9._/-]{0,250})$`)
	challenge     = regexp.MustCompile(`(\w+)="([^"]*)"`)
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

const chartLayer = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"

// pull fetches a chart from an OCI registry without an account.
func (h *helm) pull(ctx context.Context, place, version string) ([]byte, error) {
	m := registryPlace.FindStringSubmatch(place)
	if m == nil {
		return nil, errNoChart
	}
	host, name := m[1], m[2]
	if host == "docker.io" {
		host = "registry-1.docker.io"
	}
	base := "https://" + host + "/v2/" + name
	header := http.Header{"Accept": {"application/vnd.oci.image.manifest.v1+json"}}
	// A registry does not take the + of a version in a tag.
	address := base + "/manifests/" + url.PathEscape(strings.ReplaceAll(version, "+", "_"))
	raw, answer, err := h.web.Get(ctx, address, header, 1<<20)
	var status *outside.StatusError
	if errors.As(err, &status) && status.Status == http.StatusUnauthorized {
		token, err := h.token(ctx, answer.Get("WWW-Authenticate"), name)
		if err != nil {
			return nil, err
		}
		header.Set("Authorization", "Bearer "+token)
		raw, _, err = h.web.Get(ctx, address, header, 1<<20)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	var manifest struct {
		Layers []struct{ MediaType, Digest string }
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, err
	}
	for _, l := range manifest.Layers {
		if l.MediaType != chartLayer || !digestPattern.MatchString(l.Digest) {
			continue
		}
		header.Del("Accept")
		archive, _, err := h.web.Get(ctx, base+"/blobs/"+l.Digest, header, largeChart)
		if err != nil {
			return nil, err
		}
		if sum := sha256.Sum256(archive); "sha256:"+hex.EncodeToString(sum[:]) != l.Digest {
			return nil, errChanged
		}
		return archive, nil
	}
	return nil, errNoChart
}

func (h *helm) token(ctx context.Context, asked, name string) (string, error) {
	fields := map[string]string{}
	for _, m := range challenge.FindAllStringSubmatch(asked, -1) {
		fields[m[1]] = m[2]
	}
	at, err := url.Parse(fields["realm"])
	if err != nil || at.Scheme != "https" {
		return "", errors.New("the registry asks for an account")
	}
	q := at.Query()
	q.Set("service", fields["service"])
	q.Set("scope", "repository:"+name+":pull")
	at.RawQuery = q.Encode()
	raw, _, err := h.web.Get(ctx, at.String(), nil, 1<<20)
	if err != nil {
		return "", err
	}
	var t struct {
		Token  string
		Access string `json:"access_token"`
	}
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&t); err != nil {
		return "", err
	}
	if t.Token == "" {
		t.Token = t.Access
	}
	return t.Token, nil
}
