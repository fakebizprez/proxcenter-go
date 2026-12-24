package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/settings/schema"
)

// offline reports whether the installation has no way to the internet.
func offline(getenv func(string) string) bool {
	return slices.Contains([]string{"1", "true", "yes"}, strings.ToLower(schema.Trim(getenv("PROXCENTER_OFFLINE"))))
}

var semver = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$`)

// release returns the numbers of a version, or nil for one such as "dev".
func release(version string) []float64 {
	m := semver.FindStringSubmatch(version)
	if m == nil {
		return nil
	}
	out := make([]float64, 3)
	for i := range out {
		out[i], _ = strconv.ParseFloat(m[i+1], 64)
	}
	return out
}

// latest is the part of a release on GitHub that is of interest.
type latest struct {
	Tag       string `json:"tag_name"`
	URL       string `json:"html_url"`
	Notes     string `json:"body"`
	Published string `json:"published_at"`
}

// retryAfter is how long a failed look-up is remembered. Without it, every page
// waits in turn for a GitHub that cannot be reached.
const retryAfter = time.Minute

// releases asks for the newest release at most once an hour.
type releases struct {
	url string
	now func() time.Time

	mu     sync.Mutex
	found  latest
	at     time.Time
	failed error
	tried  time.Time
}

func (r *releases) latest(ctx context.Context) (latest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.at.IsZero() && r.now().Sub(r.at) < time.Hour {
		return r.found, nil
	}
	if r.failed != nil && r.now().Sub(r.tried) < retryAfter {
		return latest{}, r.failed
	}
	// The answer is for everyone, so it does not end with this request.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	found, err := r.fetch(ctx)
	if r.failed = err; err != nil {
		r.tried = r.now()
		return latest{}, err
	}
	r.found, r.at = found, r.now()
	return found, nil
}

func (r *releases) fetch(ctx context.Context) (latest, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url, nil)
	if err != nil {
		return latest{}, err
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	req.Header.Set("User-Agent", "ProxCenter")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return latest{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return latest{}, fmt.Errorf("GitHub API error: %d", resp.StatusCode)
	}
	var found latest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&found); err != nil {
		return latest{}, fmt.Errorf("read the newest release: %w", err)
	}
	return found, nil
}

// check tells every user whether there is a new version.
func (r *releases) check(c *api.Call) error {
	return c.JSON(http.StatusOK, r.compare(c.Context(), c.Kit, c.Tokens.Version))
}

type versions struct {
	Current   string  `json:"currentVersion"`
	Latest    *string `json:"latestVersion"`
	Available bool    `json:"updateAvailable"`
	URL       *string `json:"releaseUrl"`
	Notes     *string `json:"releaseNotes"`
	Date      *string `json:"releaseDate"`
	Error     *string `json:"error"`
}

func (r *releases) compare(ctx context.Context, k *api.Kit, version string) versions {
	out := versions{Current: version}
	fail := func(message string) versions { out.Error = &message; return out }
	if offline(k.Getenv) {
		return fail("offline")
	}
	current := release(version)
	if current == nil {
		return out
	}
	found, err := r.latest(ctx)
	if err != nil {
		k.Log.Error("cannot look for a new version", "error", err)
		return fail("Failed to check for updates")
	}
	text := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	tag := strings.TrimPrefix(found.Tag, "v")
	out.Latest, out.URL, out.Notes, out.Date = &tag, text(found.URL), text(found.Notes), text(found.Published)
	out.Available = slices.Compare(release(tag), current) > 0
	return out
}
