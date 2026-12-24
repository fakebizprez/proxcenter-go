package templates

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

// web asks the servers of vendors. As in Node, it uses no proxy.
var outside = &http.Client{Transport: &http.Transport{TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 30 * time.Second}}

// fetch reads an address, up to a number of bytes.
func fetch(ctx context.Context, k *api.Kit, client *http.Client, method, address string, header map[string]string, wait time.Duration, most int) (*http.Response, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, address, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "ProxCenter/"+k.Tokens.Version)
	for name, value := range header {
		req.Header.Set(name, value)
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, nil, errors.New(describe(err))
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, int64(most)+1))
	return res, body, err
}

// describe words a failed request without the address, which the message around
// it gives.
func describe(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "The operation was aborted due to timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "fetch failed (ECONNREFUSED)"
	}
	for {
		inner := errors.Unwrap(err)
		if inner == nil {
			return "fetch failed (" + err.Error() + ")"
		}
		err = inner
	}
}

const catalogLimit = 1 << 20

// outcome is what a refresh did.
type outcome struct {
	Result string `json:"result"`
	diff
	Error    *string  `json:"error"`
	Rejected []string `json:"rejected,omitzero"`
}

// refresh fetches the catalog and stores it when it is good. A failure is kept
// as the last result, and the stored catalog stays.
func refresh(c *api.Call) (outcome, error) {
	from, checked := catalogURL(c.Kit), isoNow()
	keep := func(result string, text *string) error {
		return settings.Set(c.Context(), c.DB, statusKey, authz.DefaultTenant, map[string]any{"lastCheckedAt": checked, "lastResult": result, "lastError": text})
	}
	none := diff{[]string{}, []string{}, []string{}}
	before, err := readStored(c)
	if err != nil {
		return outcome{}, err
	}
	header := map[string]string{"Accept": "application/json"}
	if before != nil && before.URL == from && before.ETag != nil {
		header["If-None-Match"] = *before.ETag
	}
	res, body, err := fetch(c.Context(), c.Kit, outside, "GET", from, header, 15*time.Second, catalogLimit)
	var fetched catalog
	switch {
	case err != nil:
	case res.StatusCode == http.StatusNotModified:
		return outcome{Result: "unchanged", diff: none}, keep("unchanged", nil)
	case res.StatusCode < 200 || res.StatusCode > 299:
		err = fmt.Errorf("HTTP %d from %s", res.StatusCode, from)
	case res.ContentLength > catalogLimit || len(body) > catalogLimit:
		err = fmt.Errorf("catalog body too large (%d bytes)", max(res.ContentLength, int64(len(body))))
	default:
		var v any
		if json.Unmarshal(body, &v) != nil {
			err = errors.New("catalog body is not valid JSON")
		} else {
			fetched, err = parseCatalog(v)
		}
	}
	if err != nil {
		text := err.Error()
		return outcome{Result: "error", diff: none, Error: &text}, keep("error", &text)
	}

	limited, rejected := bound(c.Kit, fetched, from)
	if len(rejected) > 0 {
		c.Log.Warn("images of the catalog name a host this version does not know", "images", rejected)
	}
	old := embedded
	if before != nil {
		old = before.Catalog
	}
	out := outcome{Result: "unchanged", diff: compare(old, limited), Rejected: rejected}
	next := stored{URL: from, Fetched: checked, Catalog: limited}
	if tag := res.Header.Get("ETag"); tag != "" {
		next.ETag = &tag
	}
	if before == nil || before.Catalog.Updated != limited.Updated || len(out.Added)+len(out.Updated)+len(out.Removed) > 0 {
		out.Result = "updated"
	} else {
		next.Fetched = before.Fetched
	}
	if err := settings.Set(c.Context(), c.DB, remoteKey, authz.DefaultTenant, next); err != nil {
		return outcome{}, err
	}
	return out, keep(out.Result, nil)
}

func isoNow() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z") }

func refreshNow(c *api.Call) error {
	if err := c.CanGlobally(settings.Permission); err != nil {
		return err
	}
	if !isProvider(c) {
		return api.Refuse(http.StatusForbidden, "Only the provider can refresh the image catalog")
	}
	if err := c.ProviderOnly(); err != nil {
		return err
	}
	done, err := refresh(c)
	if err != nil {
		return err
	}
	entry := audit.Entry{Action: "update", Category: "templates", ResourceType: "image_catalog", ResourceName: "cloud-images",
		Details: map[string]any{"result": done.Result, "added": len(done.Added), "updated": len(done.Updated), "removed": len(done.Removed)}}
	if done.Error != nil {
		entry.Status, entry.Error = audit.Failure, *done.Error
	}
	if _, err := c.Audit.Record(c.Context(), entry); err != nil {
		return err
	}
	_, meta, err := effective(c)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{struct {
		outcome
		Meta catalogMeta `json:"meta"`
	}{done, meta}})
}

// refreshDaily fetches the catalog shortly after the start and then once a day.
// Like Node, it takes no lease: two servers that do it at once store the same.
func refreshDaily(k *api.Kit) func(context.Context) {
	return func(ctx context.Context) {
		if !updatesItself(k) {
			return
		}
		wait := time.NewTimer(30 * time.Second)
		defer wait.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-wait.C:
			}
			req, _ := http.NewRequestWithContext(ctx, "GET", "/", nil) // cannot fail
			c := &api.Call{Kit: k, R: req}
			if done, err := refresh(c); err != nil {
				k.Log.Error("cannot refresh the image catalog", "error", err)
			} else if done.Error != nil {
				k.Log.Error("cannot refresh the image catalog", "error", *done.Error)
			} else if done.Result == "updated" {
				k.Log.Info("the image catalog was updated", "added", len(done.Added), "updated", len(done.Updated), "removed", len(done.Removed))
			}
			if err := probeBuilds(c); err != nil {
				k.Log.Error("cannot store the builds of the images", "error", err)
			}
			wait.Reset(24 * time.Hour)
		}
	}
}

// probeBuilds asks the servers of the vendors which file each image is today. A
// server that does not answer leaves what was known.
func probeBuilds(c *api.Call) error {
	current, _, err := effective(c)
	if err != nil {
		return err
	}
	before, err := readBuilds(c)
	if err != nil {
		return err
	}
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		found = map[string]*build{}
		slots = make(chan struct{}, 4)
	)
	for _, m := range current.Images {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			b := probe(c.Context(), c.Kit, m)
			if was := before[m.Slug]; was != nil {
				if b.Date == nil {
					b.Date = was.Date
				}
				if b.Release == nil {
					b.Release = was.Release
				}
			}
			if b.Date != nil || b.Release != nil {
				mu.Lock()
				defer mu.Unlock()
				found[m.Slug] = b
			}
		})
	}
	wg.Wait()
	if err := c.Context().Err(); err != nil {
		return err
	}
	return settings.Set(c.Context(), c.DB, buildsKey, authz.DefaultTenant, map[string]any{"checkedAt": isoNow(), "builds": found})
}

func probe(ctx context.Context, k *api.Kit, m cloudImage) *build {
	b := &build{}
	const wait = 10 * time.Second
	if res, _, err := fetch(ctx, k, outside, "HEAD", m.URL, nil, wait, 0); err == nil && res.StatusCode == http.StatusOK {
		if at, err := http.ParseTime(res.Header.Get("Last-Modified")); err == nil {
			date := at.UTC().Format("2006-01-02")
			b.Date = &date
		}
	}
	const most = 512 << 10
	if m.Sums != nil && wholeNumber.MatchString(m.Version) {
		if res, body, err := fetch(ctx, k, outside, "GET", *m.Sums, nil, wait, most); err == nil && res.StatusCode == http.StatusOK && len(body) <= most {
			b.Release = pointRelease(string(body), m.Version)
		}
	}
	return b
}

var (
	wholeNumber = regexp.MustCompile(`^\d+$`)
	dotted      = regexp.MustCompile(`[\d.]+`)
	twoNumbers  = regexp.MustCompile(`^(\d+)\.(\d+)$`)
)

// pointRelease returns the highest "9.8" a list of checksums names for version
// 9, or nil. A build number such as 20260526.0 is not one.
func pointRelease(sums, version string) *string {
	best := -1
	for _, run := range dotted.FindAllString(sums, -1) {
		if m := twoNumbers.FindStringSubmatch(run); m != nil && m[1] == version {
			if minor, err := strconv.Atoi(m[2]); err == nil {
				best = max(best, minor)
			}
		}
	}
	if best < 0 {
		return nil
	}
	out := fmt.Sprintf("%s.%d", version, best)
	return &out
}
