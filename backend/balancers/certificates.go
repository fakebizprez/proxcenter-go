package balancers

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// certificatesIn returns the identifiers of the certificates that some listeners name.
func certificatesIn(all []listener) []string {
	out := []string{}
	for _, l := range all {
		out = append(out, l.Certificates...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// pemsOf opens certificates of a virtual datacenter for its machines, in the order of
// their identifiers. One of another vDC is not there, whoever named it.
func pemsOf(ctx context.Context, k *api.Kit, vdc string, ids []string) (map[string]certificate, error) {
	rows, err := k.DB.Query(ctx, `SELECT id, chain, key_enc FROM balancer_certificates WHERE vdc_id = $1 AND id = ANY($2)`, vdc, ids)
	if err != nil {
		return nil, fmt.Errorf("read the certificates of a balancer: %w", err)
	}
	out := map[string]certificate{}
	var id, chain, key string
	_, err = pgx.ForEachRow(rows, []any{&id, &chain, &key}, func() error {
		plain, err := k.Keys.Decrypt(key)
		if err != nil {
			return fmt.Errorf("open the key of the certificate %s: %w", id, err)
		}
		content := chain + plain
		out[id] = certificate{Sum: sumOf(content), Content: []byte(content)}
		return nil
	})
	if err == nil && len(out) < len(ids) {
		err = errors.New("A certificate of a listener is not there")
	}
	if err != nil {
		return nil, fmt.Errorf("read the certificates of a balancer: %w", err)
	}
	return out, nil
}
