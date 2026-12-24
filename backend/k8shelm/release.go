package k8shelm

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
)

// Helm keeps each revision of a release in a Secret of its own type, named
// sh.helm.release.v1.<release>.v<revision>. A list asks only for the metadata of
// those Secrets, because each one can be a megabyte.

const (
	secretType   = "helm.sh/release.v1"
	metadataOnly = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
	readAtOnce   = 50       // revisions read for one answer. The rest come with the next.
	maxRelease   = 32 << 20 // bytes of a release that is unpacked
)

var statuses = []string{"deployed", "failed", "superseded", "uninstalled", "uninstalling", "pending-install", "pending-upgrade", "pending-rollback", "unknown"}

func statusOf(v any) string {
	if s, _ := v.(string); slices.Contains(statuses, s) {
		return s
	}
	return "unknown"
}

func validRelease(name string) bool { return len(name) <= 53 && k8s.ValidObject(name) }

// stored is a revision as the metadata of its Secret tells it.
type stored struct {
	namespace, release, secret, version string
	revision                            int
	status, created                     string
	flux                                string // the HelmRelease of Flux that carries it
}

var revisionForm = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)

func storedOf(o any) (s stored, ok bool) {
	labels := k8s.Texts(o, "metadata", "labels")
	s = stored{namespace: k8s.Namespace(o), release: labels["name"], secret: k8s.Name(o), version: k8s.Text(o, "metadata", "resourceVersion"),
		status: statusOf(labels["status"]), created: k8s.Time(k8s.At(o, "metadata", "creationTimestamp")), flux: labels["helm.toolkit.fluxcd.io/name"]}
	if s.created != "" {
		s.created = strings.TrimSuffix(s.created, "Z") + ".000Z"
	}
	s.revision, _ = strconv.Atoi(labels["version"])
	return s, labels["owner"] == "helm" && validRelease(s.release) && revisionForm.MatchString(labels["version"]) && s.namespace != "" && s.secret != ""
}

// revisions lists what is stored in a namespace, or everywhere, of one release or
// of all. The newest revision of a release comes first.
func revisions(ctx context.Context, client *k8s.Client, namespace, release string) (all map[string][]stored, more bool, err error) {
	path, selector := "/api/v1/secrets", "owner=helm"
	if namespace != "" {
		path = k8s.Path("/api/v1", "namespaces", namespace, "secrets")
	}
	if release != "" {
		selector += ",name=" + release
	}
	list, err := client.Do(ctx, k8s.Request{Path: path, Accept: metadataOnly, Query: url.Values{"labelSelector": {selector}, "fieldSelector": {"type=" + secretType}, "limit": {"500"}}})
	if err != nil {
		return nil, false, err
	}
	all = map[string][]stored{}
	for _, o := range k8s.Items(list, "items") {
		if s, ok := storedOf(o); ok {
			all[s.namespace+"/"+s.release] = append(all[s.namespace+"/"+s.release], s)
		}
	}
	for _, l := range all {
		slices.SortStableFunc(l, func(a, b stored) int { return b.revision - a.revision })
	}
	return all, k8s.Text(list, "metadata", "continue") != "", nil
}

// errDamaged says that a Secret holds no release.
var errDamaged = errors.New("the stored release cannot be read")

// read returns a release as Helm stored it, with every secret in it.
func read(ctx context.Context, client *k8s.Client, namespace, secret string) (k8s.Object, error) {
	o, err := client.Get(ctx, k8s.Path("/api/v1", "namespaces", namespace, "secrets", secret))
	if err != nil {
		return nil, err
	}
	return unpack(k8s.Text(o, "data", "release"))
}

func unpack(data string) (k8s.Object, error) {
	// The API writes a Secret in base64, and Helm did so before.
	raw, err := base64.StdEncoding.DecodeString(data)
	if err == nil {
		raw, err = base64.StdEncoding.DecodeString(string(raw))
	}
	if err != nil {
		return nil, errDamaged
	}
	if bytes.HasPrefix(raw, []byte{0x1f, 0x8b}) {
		z, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, errDamaged
		}
		if raw, err = io.ReadAll(io.LimitReader(z, maxRelease+1)); err != nil || len(raw) > maxRelease {
			return nil, errDamaged
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var release k8s.Object
	if err := d.Decode(&release); err != nil || release == nil {
		return nil, errDamaged
	}
	return release, nil
}

// refuse answers for a release that cannot be read as for a credential that
// cannot be used, as Node does.
func refuse(err error) error {
	if errors.Is(err, errDamaged) {
		return k8s.Refuse(k8s.ErrConfig)
	}
	return k8s.Refuse(err)
}

// newest reads the newest revision of a release.
func newest(ctx context.Context, client *k8s.Client, namespace, release string) (k8s.Object, error) {
	all, _, err := revisions(ctx, client, namespace, release)
	if err != nil {
		return nil, err
	}
	have := all[namespace+"/"+release]
	if len(have) == 0 {
		return nil, errGone
	}
	o, err := read(ctx, client, namespace, have[0].secret)
	if err == nil && !isRelease(o, namespace, release) {
		return nil, errGone
	}
	return o, err
}

var errGone = &k8s.Error{Status: 404}

// isRelease reports whether what a Secret holds is the release its name says.
func isRelease(o any, namespace, name string) bool {
	return k8s.Text(o, "name") == name && k8s.Text(o, "namespace") == namespace
}

// summary is a revision in a list.
type summary struct {
	Revision     int    `json:"revision"`
	Status       string `json:"status"`
	Chart        string `json:"chart,omitempty"`
	ChartVersion string `json:"chartVersion,omitempty"`
	AppVersion   string `json:"appVersion,omitempty"`
	Description  string `json:"description,omitempty"`
	Updated      string `json:"updatedAt,omitempty"`
}

func summarize(o any, s stored) summary {
	chart, info := k8s.At(o, "chart", "metadata"), k8s.At(o, "info")
	status := s.status
	if given := k8s.At(info, "status"); given != nil {
		status = statusOf(given)
	}
	return summary{s.revision, status, k8s.String(chart, "name"), k8s.String(chart, "version"), k8s.String(chart, "appVersion"),
		// It may repeat an error of the cluster, with a value in it.
		k8s.Cut(k8s.MaskAll(audit.HidePassword(k8s.String(info, "description")), secretsOf(o)), 1000),
		cmp.Or(k8s.String(info, "last_deployed"), k8s.String(info, "first_deployed"), s.created)}
}

// summaries keeps what was read of a revision. Only its status changes later, and
// then it has another version.
type summaries struct {
	mu  sync.Mutex
	all map[string]summary
}

// summarizeAll reads the revisions that are not kept yet, as far as one answer
// may. One that is missing in the result was not read.
func summarizeAll(ctx context.Context, k *api.Kit, cl *k8s.Cluster, client *k8s.Client, wanted []stored) map[stored]summary {
	kept := api.Shared(k, func() *summaries { return &summaries{all: map[string]summary{}} })
	key := func(s stored) string { return cl.ID + "/" + s.namespace + "/" + s.secret + "/" + s.version }
	out := map[stored]summary{}
	var missing []stored
	kept.mu.Lock()
	for _, s := range wanted {
		if have, ok := kept.all[key(s)]; ok {
			out[s] = have
		} else if len(missing) < readAtOnce {
			missing = append(missing, s)
		}
	}
	kept.mu.Unlock()
	k8sfind.Each(len(missing), 4, func(i int) {
		o, err := read(ctx, client, missing[i].namespace, missing[i].secret)
		if err != nil {
			return
		}
		s := summarize(o, missing[i])
		kept.mu.Lock()
		defer kept.mu.Unlock()
		if len(kept.all) >= 5000 {
			clear(kept.all)
		}
		kept.all[key(missing[i])], out[missing[i]] = s, s
	})
	return out
}
