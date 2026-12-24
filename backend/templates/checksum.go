package templates

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// integrity tells the node how to check what it downloads. An image of the
// catalog must match the checksum that its vendor publishes.
func (j *job) integrity() (proxmox.Form, error) {
	verify := func(on bool) proxmox.Form {
		if on {
			return proxmox.Form{{"verify-certificates", "1"}}
		}
		return proxmox.Form{{"verify-certificates", "0"}}
	}
	if j.image.own != nil {
		return verify(!j.image.own.InsecureTLS), nil
	}
	// The operator vouches for the images of an own mirror.
	if strings.TrimSpace(j.Getenv("TEMPLATE_CATALOG_URL")) != "" && setTo(j.Getenv("TEMPLATE_CATALOG_INSECURE_TLS"), "true", "1", "yes", "on") && !trustedURL(j.image.URL) {
		return verify(false), nil
	}
	on, err := verifiesTLS(j.Call)
	if err != nil {
		return nil, err
	}
	if j.image.Sums == nil || !strings.HasPrefix(strings.ToLower(*j.image.Sums), "https://") {
		return verify(on), nil
	}
	client := &http.Client{Transport: &http.Transport{Proxy: throughProxy(j.Kit), TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true}}
	kind, sum, err := fetchChecksum(j.Context(), j.Kit, client, j.image.URL, *j.image.Sums)
	if err != nil {
		return nil, err
	}
	return append(verify(on), proxmox.Form{{"checksum", sum}, {"checksum-algorithm", kind}}...), nil
}

// throughProxy follows HTTPS_PROXY and NO_PROXY as Node reads them.
func throughProxy(k *api.Kit) func(*http.Request) (*url.URL, error) {
	first := func(names ...string) string {
		for _, name := range names {
			if v := k.Getenv(name); v != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	proxy, except := first("HTTPS_PROXY", "https_proxy"), first("NO_PROXY", "no_proxy")
	return func(r *http.Request) (*url.URL, error) {
		host := strings.ToLower(r.URL.Hostname())
		for entry := range strings.SplitSeq(strings.ToLower(except), ",") {
			if entry = strings.TrimPrefix(strings.TrimSpace(entry), "."); entry != "" && (entry == "*" || host == entry || strings.HasSuffix(host, "."+entry)) {
				return nil, nil
			}
		}
		if proxy == "" {
			return nil, nil
		}
		return url.Parse(proxy)
	}
}

const longestSums = 2 << 20

// fetchChecksum reads the checksum of an image from the list of its vendor.
func fetchChecksum(ctx context.Context, k *api.Kit, client *http.Client, image, sums string) (kind, sum string, err error) {
	res, body, err := fetch(ctx, k, client, http.MethodGet, sums, map[string]string{"Accept": "text/plain, */*"}, 15*time.Second, longestSums)
	switch {
	case err != nil:
		return "", "", fmt.Errorf("cannot read %s: %w", sums, err)
	case res.StatusCode < 200 || res.StatusCode > 299:
		return "", "", fmt.Errorf("HTTP %d from %s", res.StatusCode, sums)
	case len(body) > longestSums:
		return "", "", errors.New("the checksum manifest is too large")
	}
	name := ""
	if u, err := url.Parse(image); err == nil {
		name = u.Path[strings.LastIndex(strings.TrimRight(u.Path, "/"), "/")+1:]
	}
	if kind, sum = findChecksum(string(body), strings.TrimRight(name, "/")); sum == "" {
		return "", "", fmt.Errorf("%s lists no SHA-256/384/512 checksum for %s", sums, name)
	}
	return kind, sum, nil
}

var (
	sumLine    = regexp.MustCompile(`^([0-9a-fA-F]{64,128})(?:\s+\*?(\S.*?))?\s*$`)
	bsdSumLine = regexp.MustCompile(`^SHA(256|384|512)\s*\((.+)\)\s*=\s*([0-9a-fA-F]{64,128})\s*$`)
	sumKinds   = map[int]string{64: "sha256", 96: "sha384", 128: "sha512"}
)

// findChecksum finds a file in a list as sha256sum or BSD writes it. A list with
// one checksum and no name is about that file.
func findChecksum(list, file string) (kind, sum string) {
	if file == "" {
		return "", ""
	}
	entries, bare := 0, ""
	for line := range strings.SplitSeq(list, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if m := bsdSumLine.FindStringSubmatch(line); m != nil {
			entries++
			if strings.TrimSpace(m[2]) != file {
				continue
			}
			if kind = sumKinds[len(m[3])]; kind != "sha"+m[1] {
				return "", ""
			}
			return kind, strings.ToLower(m[3])
		}
		m := sumLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		entries++
		name := strings.TrimSpace(m[2])
		if name == "" {
			bare = m[1]
			continue
		}
		if name == file || name[strings.LastIndex(name, "/")+1:] == file {
			if kind = sumKinds[len(m[1])]; kind == "" {
				return "", ""
			}
			return kind, strings.ToLower(m[1])
		}
	}
	if kind = sumKinds[len(bare)]; entries == 1 && kind != "" {
		return kind, strings.ToLower(bare)
	}
	return "", ""
}
