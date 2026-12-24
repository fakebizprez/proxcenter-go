package k8smetrics

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// failure is why there are no metrics. The page explains each code, so a route
// answers it with 200.
type failure string

func (f failure) Error() string { return "no metrics: " + string(f) }

const (
	noPrometheus = failure("no_prometheus")
	noContainers = failure("no_cadvisor") // Prometheus does not collect the metrics of containers
	unreachable  = failure("unreachable")
	forbidden    = failure("forbidden")
	late         = failure("timeout")
	badAnswer    = failure("bad_answer")
	badConfig    = failure("config")
	badTLS       = failure("tls")
	blocked      = failure("blocked")
	tooLarge     = failure("too_large")
	notFound     = failure("not_found")
)

const (
	patience  = 15 * time.Second
	maxAnswer = 5 << 20
	sourceAge = 5 * time.Minute  // what is known of a source
	answerAge = 30 * time.Second // an answer, or a failure that may pass
)

// codeOf returns the failure behind an error of the network or a cluster.
func codeOf(err error) failure {
	var f failure
	var slow net.Error
	var untrusted *tls.CertificateVerificationError
	switch {
	case errors.As(err, &f):
		return f
	case errors.Is(err, k8s.ErrConfig):
		return badConfig
	case errors.Is(err, k8s.ErrBlocked):
		return blocked
	case errors.As(err, &untrusted):
		return badTLS
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &slow) && slow.Timeout():
		return late
	}
	return unreachable
}

// refused is the failure behind what a Service of the cluster answered.
func refused(err error) failure {
	var e *k8s.Error
	switch {
	case errors.Is(err, k8sfind.ErrNotJSON):
		return badAnswer
	case !errors.As(err, &e):
		return codeOf(err)
	case e.Status == http.StatusUnauthorized, e.Status == http.StatusForbidden:
		return forbidden
	case e.Status == http.StatusBadRequest, e.Status == http.StatusUnprocessableEntity, e.Status == http.StatusBadGateway:
		return badAnswer
	}
	return unreachable
}

// prometheus is a Prometheus that can be asked.
type prometheus struct {
	id       string
	matchers string
	get      func(ctx context.Context, path string, q url.Values) (any, error)
	memory   *memory
}

type entry[T any] struct {
	value T
	err   error
	until time.Time
}

type cache[T any] map[string]entry[T]

// memory keeps what was found and answered, so that the charts of a page do not
// ask for the same again.
type memory struct {
	mu      sync.Mutex
	sources cache[*prometheus]
	answers cache[[]any]
}

func remember(k *api.Kit) *memory {
	return api.Shared(k, func() *memory { return &memory{sources: cache[*prometheus]{}, answers: cache[[]any]{}} })
}

func keep[T any](m *memory, in cache[T], key string, value T, err error, age time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for k, e := range in {
		if !now.Before(e.until) || len(in) > 2000 {
			delete(in, k)
		}
	}
	in[key] = entry[T]{value, err, now.Add(age)}
}

func kept[T any](m *memory, in cache[T], key string) (e entry[T], ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok = in[key]
	return e, ok && time.Now().Before(e.until)
}

// forget drops what is known of a cluster.
func (m *memory) forget(cluster string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.sources {
		if strings.HasPrefix(k, cluster+":") {
			delete(m.sources, k)
		}
	}
	for k := range m.answers {
		if strings.HasPrefix(k, cluster+":") {
			delete(m.answers, k)
		}
	}
}

// find returns the Prometheus of a cluster: the one that is set, or the first
// inside the cluster that knows its containers. An error is a failure.
func find(c *api.Call, cl *k8s.Cluster, s *setting) (*prometheus, error) {
	m := remember(c.Kit)
	if s == nil {
		s = &setting{Mode: auto}
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	key := fmt.Sprintf("%s:%d:%s:%s", cl.ID, cl.Version, raw, s.token)
	if e, ok := kept(m, m.sources, key); ok {
		return e.value, e.err
	}
	p, err := look(c, cl, s)
	age := sourceAge
	if err != nil {
		if c.Context().Err() != nil {
			return nil, unreachable // the caller left, which says nothing of the source
		}
		f := codeOf(err)
		if err = f; f != noPrometheus && f != noContainers && f != badConfig {
			age = answerAge
		}
	}
	keep(m, m.sources, key, p, err, age)
	return p, err
}

func look(c *api.Call, cl *k8s.Cluster, s *setting) (*prometheus, error) {
	m := remember(c.Kit)
	if s.Mode == external {
		get, err := outside(c, s)
		return &prometheus{cl.ID + ":" + *s.URL, deref(s.Matchers), get, m}, err
	}
	client, err := cl.Client()
	if err != nil {
		return nil, badConfig
	}
	inside := func(at k8sfind.Service) *prometheus {
		return &prometheus{fmt.Sprintf("%s:%v", cl.ID, at), deref(s.Matchers), func(ctx context.Context, path string, q url.Values) (any, error) {
			v, err := at.Get(ctx, client, path, q, patience, maxAnswer)
			if err != nil {
				return nil, refused(err)
			}
			return v, nil
		}, m}
	}
	if s.Mode == service {
		return inside(k8sfind.Service{Namespace: *s.Namespace, Name: *s.Name, Port: int64(*s.Port)}), nil
	}
	all, err := k8sfind.Prometheuses(c.Context(), c.Kit, cl)
	if err != nil {
		return nil, err
	}
	err = noPrometheus
	for _, at := range all { // one after the other: the first with metrics is the one
		p := inside(at)
		n, failed := p.containers(c.Context())
		if failed == nil && n > 0 {
			return p, nil
		}
		if err == noPrometheus {
			err = noContainers
		}
		if failed != nil {
			err = failed
		}
	}
	return nil, err
}

// outside returns how to ask a Prometheus that is not in the cluster. It follows
// no redirect, so that the token goes nowhere else.
func outside(c *api.Call, s *setting) (func(context.Context, string, url.Values) (any, error), error) {
	guard, err := k8s.TenantGuard(c)
	if err != nil {
		return nil, err
	}
	origin, path, err := proxmox.SplitURL(*s.URL)
	if err != nil {
		return nil, badConfig
	}
	t := guard.Transport()
	t.TLSClientConfig = &tls.Config{InsecureSkipVerify: s.Insecure, MinVersion: tls.VersionTLS12}
	if deref(s.CA) != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM([]byte(*s.CA))
		t.TLSClientConfig.RootCAs = pool
	}
	hc := &http.Client{Transport: t, Timeout: patience, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base, token := origin+strings.TrimRight(path, "/")+"/", s.token
	return func(ctx context.Context, path string, q url.Values) (any, error) {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path+"?"+q.Encode(), nil)
		if err != nil {
			return nil, badConfig
		}
		r.Header.Set("User-Agent", "ProxCenter")
		r.Header.Set("Accept", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := hc.Do(r)
		if err != nil {
			return nil, codeOf(err)
		}
		defer func() { _ = res.Body.Close() }()
		raw, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
		switch {
		case err != nil:
			return nil, codeOf(err)
		case len(raw) > maxAnswer:
			return nil, tooLarge
		case res.StatusCode == http.StatusUnauthorized, res.StatusCode == http.StatusForbidden:
			return nil, forbidden
		}
		v, err := k8s.Decode(raw)
		if err != nil {
			return nil, badAnswer
		}
		return v, nil
	}, nil
}

// ask returns the result of a query. Anything but an answer of Prometheus is a
// failure.
func (p *prometheus) ask(ctx context.Context, path string, q url.Values) ([]any, error) {
	key := p.id + ":" + path + "?" + q.Encode()
	if e, ok := kept(p.memory, p.memory.answers, key); ok {
		return e.value, nil
	}
	v, err := p.get(ctx, path, q)
	if err != nil {
		return nil, err
	}
	result, ok := k8s.At(v, "data", "result").([]any)
	if !ok || k8s.Text(v, "status") != "success" {
		return nil, badAnswer
	}
	keep(p.memory, p.memory.answers, key, result, nil, answerAge)
	return result, nil
}

func (p *prometheus) now(ctx context.Context, query string) ([]any, error) {
	return p.ask(ctx, "api/v1/query", url.Values{"query": {query}})
}

func (p *prometheus) over(ctx context.Context, query string, r span) ([]any, error) {
	n := func(v int64) []string { return []string{strconv.FormatInt(v, 10)} }
	return p.ask(ctx, "api/v1/query_range", url.Values{"query": {query}, "start": n(r.start), "end": n(r.end), "step": n(r.step)})
}

// containers counts the containers a Prometheus knows.
func (p *prometheus) containers(ctx context.Context) (float64, error) {
	query := "count(" + cpuUsage + ")"
	if p.matchers != "" {
		query = "count(" + cpuUsage + "{" + p.matchers + "})"
	}
	result, err := p.now(ctx, query)
	if err != nil || len(result) == 0 {
		return 0, err
	}
	_, n := sample(k8s.At(result[0], "value"))
	if math.IsNaN(n) {
		n = 0
	}
	return n, nil
}

// sample reads a pair of a time and a value, NaN when it has none.
func sample(v any) (at, value float64) {
	pair, _ := v.([]any)
	if len(pair) != 2 {
		return 0, math.NaN()
	}
	t, _ := pair[0].(json.Number)
	at, _ = t.Float64()
	text, _ := pair[1].(string)
	value, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsInf(value, 0) {
		value = math.NaN()
	}
	return at, value
}

type topRow struct {
	Namespace string  `json:"namespace"`
	Pod       string  `json:"pod"`
	Value     float64 `json:"value"`
}

// top shows the ten pods that use the most now.
func top(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	s, err := stored(c, c.DB, cl, "")
	if err != nil {
		return err
	}
	out := struct {
		CPU    []topRow `json:"cpu"`
		Memory []topRow `json:"memory"`
		Error  failure  `json:"error,omitempty"`
	}{CPU: []topRow{}, Memory: []topRow{}}
	p, err := find(c, cl, s)
	if err != nil {
		out.Error = codeOf(err)
		return c.JSON(http.StatusOK, out)
	}
	all := "{" + with(everyContainer, p.matchers) + "}"
	queries := []string{"rate(" + cpuUsage + all + "[5m])", memoryUsage + all}
	found, failed := make([][]any, 2), make([]error, 2)
	k8sfind.Each(2, 2, func(i int) {
		found[i], failed[i] = p.now(c.Context(), "topk(10, sum by (namespace, pod) ("+queries[i]+"))")
	})
	if err := cmp.Or(failed[0], failed[1]); err != nil {
		out.Error = codeOf(err)
		return c.JSON(http.StatusOK, out)
	}
	rows := func(result []any) []topRow {
		out := []topRow{}
		for _, r := range result {
			if _, value := sample(k8s.At(r, "value")); !math.IsNaN(value) {
				out = append(out, topRow{k8s.Text(r, "metric", "namespace"), k8s.Text(r, "metric", "pod"), value})
			}
		}
		return out
	}
	out.CPU, out.Memory = rows(found[0]), rows(found[1])
	return c.JSON(http.StatusOK, out)
}
