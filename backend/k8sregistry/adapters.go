package k8sregistry

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const (
	maxRepositories = 1000
	maxTags         = 500
	pageSize        = 100
)

// item is a repository or a tag: a name and what else the registry says of it.
type item map[string]any

type listing struct {
	items []item
	cut   bool // there is more
}

func (l listing) limit(n int) listing {
	if len(l.items) > n {
		l.items, l.cut = l.items[:n], true
	}
	return l
}

// adapter reads one kind of registry.
type adapter interface {
	check(ctx context.Context) error
	repositories(ctx context.Context) (listing, error)
	tags(ctx context.Context, ref string) (listing, error)
}

// open returns the adapter of a registry. It calls nothing yet.
func open(r remote, guard k8s.Guard) adapter {
	cl := newClient(r, guard)
	switch r.Kind {
	case harbor:
		return &harborAPI{cl, r, r.URL + "/api/v2.0"}
	case gitlab:
		return &gitlabAPI{client: cl, remote: r, base: r.URL + "/api/v4"}
	case ghcr:
		return &githubAPI{client: cl, remote: r, images: &distribution{cl, r, "https://" + r.Host, map[string]string{}}}
	case dockerHub:
		return &hubAPI{client: cl, remote: r}
	}
	origin, _, _ := proxmox.SplitURL(r.URL)
	return &plainAPI{&distribution{cl, r, origin, map[string]string{}}}
}

var repositoryPart = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)

// repository refuses anything but the path of a repository. No part of it can
// move in a URL.
func repository(name string) error {
	if name == "" || len(name) > 255 {
		return &failure{code: badURL}
	}
	for part := range strings.SplitSeq(name, "/") {
		if !repositoryPart.MatchString(part) {
			return &failure{code: badURL}
		}
	}
	return nil
}

// page is one page of a list with numbered pages.
type page struct {
	items []item
	more  bool
	cut   bool // the registry gives no more pages to this caller
}

func numbered(limit int, read func(n int) (page, error)) (listing, error) {
	out := listing{items: []item{}}
	more := true
	for n := 1; more && len(out.items) < limit; n++ {
		p, err := read(n)
		if err != nil {
			return listing{}, err
		}
		out.items = append(out.items, p.items...)
		more, out.cut = p.more && len(p.items) > 0, p.cut
	}
	out.cut = out.cut || more
	return out.limit(limit), nil
}

// entries returns the objects of a list. Nothing counts as an empty one.
func entries(v any) ([]k8s.Object, error) {
	all, ok := v.([]any)
	if !ok && v != nil {
		return nil, &failure{code: badAnswer}
	}
	out := make([]k8s.Object, len(all))
	for i, one := range all {
		if out[i], ok = one.(k8s.Object); !ok {
			return nil, &failure{code: badAnswer}
		}
	}
	return out, nil
}

// carry copies a field when the registry has given it.
func (i item) carry(field string, from k8s.Object, name string) {
	switch v, ok := from[name]; v.(type) {
	case []any, k8s.Object:
	default:
		if ok {
			i[field] = v
		}
	}
}

func text(o k8s.Object, name string) (string, error) {
	s, ok := o[name].(string)
	if !ok || s == "" {
		return "", &failure{code: badAnswer}
	}
	return s, nil
}

func (cl *client) read(ctx context.Context, address string, h header) (any, *answer, error) {
	a, err := cl.send(ctx, http.MethodGet, address, append(header{"Accept", "application/json"}, h...), nil)
	if err != nil {
		return nil, nil, err
	}
	v, err := a.json()
	return v, a, err
}

func isFailure(err error, code string) bool {
	var f *failure
	return errors.As(err, &f) && f.code == code
}

// plainAPI is a registry with nothing but the API of images.
type plainAPI struct{ *distribution }

func (p *plainAPI) check(ctx context.Context) error {
	defer p.close()
	a, err := p.get(ctx, p.base+"/v2/", "")
	if err != nil {
		return err
	}
	return a.ok()
}

func (p *plainAPI) repositories(ctx context.Context) (listing, error) {
	defer p.close()
	found, err := p.pages(ctx, "/v2/_catalog?n="+strconv.Itoa(pageSize), "registry:catalog:*", "repositories", maxRepositories)
	for _, one := range found.items {
		one["ref"] = one["name"]
	}
	return found, err
}

func (p *plainAPI) tags(ctx context.Context, ref string) (listing, error) {
	defer p.close()
	return p.tagsOf(ctx, ref)
}

func (d *distribution) tagsOf(ctx context.Context, ref string) (listing, error) {
	if err := repository(ref); err != nil {
		return listing{}, err
	}
	return d.pages(ctx, "/v2/"+ref+"/tags/list?n="+strconv.Itoa(pageSize), "repository:"+ref+":pull", "tags", maxTags)
}

type harborAPI struct {
	*client
	remote
	base string
}

func (h *harborAPI) headers() header {
	if own := basic(h.remote); own != "" {
		return header{"Authorization", own}
	}
	return nil
}

func (h *harborAPI) page(ctx context.Context, n int) (page, error) {
	v, a, err := h.read(ctx, h.base+"/repositories?page="+strconv.Itoa(n)+"&page_size="+strconv.Itoa(pageSize), h.headers())
	if err != nil {
		return page{}, err
	}
	all, err := entries(v)
	if err != nil {
		return page{}, err
	}
	p := page{more: len(all) == pageSize}
	if total, err := strconv.ParseFloat(a.header.Get("X-Total-Count"), 64); err == nil {
		p.more = float64(n*pageSize) < total
	}
	for _, o := range all {
		name, err := text(o, "name")
		if err != nil {
			return page{}, err
		}
		one := item{"name": name, "ref": name}
		one.carry("tagCount", o, "artifact_count")
		one.carry("updatedAt", o, "update_time")
		p.items = append(p.items, one)
	}
	return p, nil
}

func (h *harborAPI) check(ctx context.Context) error {
	defer h.close()
	_, err := h.page(ctx, 1)
	return err
}

func (h *harborAPI) repositories(ctx context.Context) (listing, error) {
	defer h.close()
	return numbered(maxRepositories, func(n int) (page, error) { return h.page(ctx, n) })
}

func (h *harborAPI) tags(ctx context.Context, ref string) (listing, error) {
	defer h.close()
	if err := repository(ref); err != nil {
		return listing{}, err
	}
	project, name, ok := strings.Cut(ref, "/")
	if !ok {
		return listing{}, &failure{code: badURL}
	}
	// Harbor wants the slashes in the name of a repository encoded twice.
	at := h.base + "/projects/" + proxmox.Escape(project) + "/repositories/" + proxmox.Escape(proxmox.Escape(name)) + "/artifacts?with_tag=true&page_size=" + strconv.Itoa(pageSize) + "&page="
	return numbered(maxTags, func(n int) (page, error) {
		v, _, err := h.read(ctx, at+strconv.Itoa(n), h.headers())
		if err != nil {
			return page{}, err
		}
		all, err := entries(v)
		if err != nil {
			return page{}, err
		}
		p := page{more: len(all) == pageSize}
		for _, artifact := range all {
			tags, err := entries(artifact["tags"])
			if err != nil {
				return page{}, err
			}
			for _, t := range tags {
				name, err := text(t, "name")
				if err != nil {
					return page{}, err
				}
				one := item{"name": name}
				one.carry("digest", artifact, "digest")
				one.carry("size", artifact, "size")
				one.carry("updatedAt", artifact, "push_time")
				if t["push_time"] != nil {
					one.carry("updatedAt", t, "push_time")
				}
				p.items = append(p.items, one)
			}
		}
		return p, nil
	})
}

type gitlabAPI struct {
	*client
	remote
	base string
	// scope is projects or groups, once it is known which the namespace is.
	scope string
}

func (g *gitlabAPI) headers() header {
	if g.Secret == "" {
		return nil
	}
	return header{"Private-Token", g.Secret}
}

// either reads from the first of two places, and from the second when the first
// is not there. It remembers in scope which one it was.
func either(scope *string, first, second string, read func(scope string) (any, *answer, error)) (any, *answer, error) {
	if *scope != "" {
		return read(*scope)
	}
	v, a, err := read(first)
	*scope = first
	if isFailure(err, notFound) {
		v, a, err = read(second)
		*scope = second
	}
	return v, a, err
}

func (g *gitlabAPI) page(ctx context.Context, n int) (page, error) {
	v, a, err := either(&g.scope, "projects", "groups", func(scope string) (any, *answer, error) {
		return g.read(ctx, g.base+"/"+scope+"/"+proxmox.Escape(deref(g.Namespace))+"/registry/repositories?per_page="+strconv.Itoa(pageSize)+"&page="+strconv.Itoa(n)+"&tags_count=true", g.headers())
	})
	if err != nil {
		return page{}, err
	}
	all, err := entries(v)
	if err != nil {
		return page{}, err
	}
	p := page{more: a.header.Get("X-Next-Page") != ""}
	for _, o := range all {
		path, err := text(o, "path")
		if err != nil {
			return page{}, err
		}
		one := item{"name": strings.ToLower(path), "ref": strconv.FormatInt(k8s.Int(o, "project_id"), 10) + ":" + strconv.FormatInt(k8s.Int(o, "id"), 10)}
		one.carry("tagCount", o, "tags_count")
		one.carry("updatedAt", o, "created_at")
		p.items = append(p.items, one)
	}
	return p, nil
}

func (g *gitlabAPI) check(ctx context.Context) error {
	defer g.close()
	_, err := g.page(ctx, 1)
	return err
}

func (g *gitlabAPI) repositories(ctx context.Context) (listing, error) {
	defer g.close()
	return numbered(maxRepositories, func(n int) (page, error) { return g.page(ctx, n) })
}

var gitlabRef = regexp.MustCompile(`^([0-9]+):([0-9]+)$`)

func (g *gitlabAPI) tags(ctx context.Context, ref string) (listing, error) {
	defer g.close()
	m := gitlabRef.FindStringSubmatch(ref)
	if m == nil {
		return listing{}, &failure{code: badURL}
	}
	return numbered(maxTags, func(n int) (page, error) {
		v, a, err := g.read(ctx, g.base+"/projects/"+m[1]+"/registry/repositories/"+m[2]+"/tags?per_page="+strconv.Itoa(pageSize)+"&page="+strconv.Itoa(n), g.headers())
		if err != nil {
			return page{}, err
		}
		all, err := entries(v)
		if err != nil {
			return page{}, err
		}
		p := page{more: a.header.Get("X-Next-Page") != ""}
		for _, o := range all {
			name, err := text(o, "name")
			if err != nil {
				return page{}, err
			}
			p.items = append(p.items, item{"name": name})
		}
		return p, nil
	})
}

type githubAPI struct {
	*client
	remote
	images *distribution
	scope  string
}

func (g *githubAPI) page(ctx context.Context, n int) (page, error) {
	owner := strings.ToLower(deref(g.Namespace))
	h := header{"Accept", "application/vnd.github+json", "X-GitHub-Api-Version", "2022-11-28"}
	if g.Secret != "" {
		h = append(h, "Authorization", "Bearer "+g.Secret)
	}
	v, a, err := either(&g.scope, "orgs", "users", func(scope string) (any, *answer, error) {
		return g.read(ctx, g.URL+"/"+scope+"/"+proxmox.Escape(owner)+"/packages?package_type=container&per_page="+strconv.Itoa(pageSize)+"&page="+strconv.Itoa(n), h)
	})
	if err != nil {
		return page{}, err
	}
	all, err := entries(v)
	if err != nil {
		return page{}, err
	}
	next, err := a.next(g.URL)
	p := page{more: next != "" || err != nil}
	for _, o := range all {
		name, err := text(o, "name")
		if err != nil {
			return page{}, err
		}
		name = owner + "/" + strings.ToLower(name)
		one := item{"name": name, "ref": name}
		one.carry("updatedAt", o, "updated_at")
		p.items = append(p.items, one)
	}
	return p, nil
}

func (g *githubAPI) check(ctx context.Context) error {
	defer g.close()
	_, err := g.page(ctx, 1)
	return err
}

func (g *githubAPI) repositories(ctx context.Context) (listing, error) {
	defer g.close()
	return numbered(maxRepositories, func(n int) (page, error) { return g.page(ctx, n) })
}

func (g *githubAPI) tags(ctx context.Context, ref string) (listing, error) {
	defer g.close()
	return g.images.tagsOf(ctx, ref)
}

type hubAPI struct {
	*client
	remote
	bearer string
}

func (h *hubAPI) headers(ctx context.Context) (header, error) {
	if deref(h.Username) == "" || h.Secret == "" {
		return nil, nil
	}
	if h.bearer == "" {
		a, err := h.send(ctx, http.MethodPost, h.URL+"/v2/auth/token", header{"Content-Type", "application/json", "Accept", "application/json"}, map[string]string{"identifier": *h.Username, "secret": h.Secret})
		if err != nil {
			return nil, err
		}
		v, err := a.json()
		if err != nil {
			return nil, err
		}
		if h.bearer = k8s.Text(v, "access_token"); h.bearer == "" {
			return nil, &failure{code: noAccess}
		}
	}
	return header{"Authorization", "Bearer " + h.bearer}, nil
}

func (h *hubAPI) results(ctx context.Context, path string, n int, one func(k8s.Object) (item, error)) (page, error) {
	own, err := h.headers(ctx)
	if err != nil {
		return page{}, err
	}
	v, _, err := h.read(ctx, h.URL+"/v2/namespaces/"+path+"?page_size="+strconv.Itoa(pageSize)+"&page="+strconv.Itoa(n), own)
	if n > 1 && h.Secret == "" && isFailure(err, noAccess) {
		return page{cut: true}, nil // who has not signed in gets one page
	}
	if err != nil {
		return page{}, err
	}
	all, err := entries(k8s.At(v, "results"))
	if err != nil {
		return page{}, err
	}
	p := page{more: k8s.Text(v, "next") != ""}
	for _, o := range all {
		i, err := one(o)
		if err != nil {
			return page{}, err
		}
		p.items = append(p.items, i)
	}
	return p, nil
}

func (h *hubAPI) page(ctx context.Context, n int) (page, error) {
	ns := strings.ToLower(deref(h.Namespace))
	return h.results(ctx, proxmox.Escape(ns)+"/repositories", n, func(o k8s.Object) (item, error) {
		name, err := text(o, "name")
		name = strings.ToLower(ns + "/" + name)
		one := item{"name": name, "ref": name}
		one.carry("updatedAt", o, "last_updated")
		return one, err
	})
}

func (h *hubAPI) check(ctx context.Context) error {
	defer h.close()
	_, err := h.page(ctx, 1)
	return err
}

func (h *hubAPI) repositories(ctx context.Context) (listing, error) {
	defer h.close()
	return numbered(maxRepositories, func(n int) (page, error) { return h.page(ctx, n) })
}

func (h *hubAPI) tags(ctx context.Context, ref string) (listing, error) {
	defer h.close()
	if err := repository(ref); err != nil {
		return listing{}, err
	}
	ns, name, ok := strings.Cut(ref, "/")
	if !ok {
		return listing{}, &failure{code: badURL}
	}
	return numbered(maxTags, func(n int) (page, error) {
		return h.results(ctx, proxmox.Escape(ns)+"/repositories/"+proxmox.Escape(name)+"/tags", n, func(o k8s.Object) (item, error) {
			name, err := text(o, "name")
			one := item{"name": name}
			one.carry("digest", o, "digest")
			one.carry("size", o, "full_size")
			one.carry("updatedAt", o, "last_updated")
			return one, err
		})
	})
}
