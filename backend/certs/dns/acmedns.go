package dns

import (
	"context"
	"net/http"
)

// acmeDNS is an account of acme-dns. The record of each domain is an alias of
// the account's own name, so the name asked for does not matter.
//
// The server keeps the last two values and drops older ones by itself.
type acmeDNS struct {
	api
	account string
}

func openACMEDNS(c map[string]string, client *http.Client) (server, error) {
	root, err := apiRoot("acme-dns", c["apiUrl"])
	if err != nil {
		return nil, err
	}
	header := http.Header{"X-Api-User": {c["username"]}, "X-Api-Key": {c["password"]}, "Content-Type": {"application/json"}}
	return &acmeDNS{api{"acme-dns", root.String(), header, client}, c["subdomain"]}, nil
}

func (a *acmeDNS) add(ctx context.Context, _, value string) error {
	_, err := a.send(ctx, http.MethodPost, "/update", map[string]string{"subdomain": a.account, "txt": value}, nil)
	return err
}

func (a *acmeDNS) remove(context.Context, string, string) error { return nil }

// check can only tell that the server answers: it has nothing to read.
func (a *acmeDNS) check(ctx context.Context, _ string) error {
	plain := a.api
	plain.header = http.Header{}
	_, err := plain.send(ctx, http.MethodGet, "/health", nil, nil, http.StatusNotFound)
	return err
}
