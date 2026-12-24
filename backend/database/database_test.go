package database

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for query, want := range map[string]struct{ tls, verify bool }{
		"": {false, false},
		"?schema=public&connection_limit=5&pool_timeout=3": {false, false},
		"?sslmode=disable":                        {false, false},
		"?sslmode=no-verify":                      {true, false},
		"?sslmode=require":                        {true, true},
		"?sslmode=verify-ca":                      {true, true},
		"?sslmode=verify-full&sslrootcert=system": {true, true},
		"?sslmode=require&uselibpqcompat=true":    {true, false},
	} {
		c, err := parse("postgresql://u:p@db.example.test:5432/px"+query, 0)
		if err != nil {
			t.Errorf("%q: %v", query, err)
			continue
		}
		tls := c.ConnConfig.TLSConfig
		if (tls != nil) != want.tls || tls != nil && tls.InsecureSkipVerify == want.verify {
			t.Errorf("%q: wrong TLS settings %+v", query, tls)
		}
		if len(c.ConnConfig.Fallbacks) != 0 {
			t.Errorf("%q: may fall back to another mode", query)
		}
		for name := range c.ConnConfig.RuntimeParams {
			if name != "search_path" {
				t.Errorf("%q: sends %s to PostgreSQL", query, name)
			}
		}
	}
	c, err := parse("postgresql://u@h/px?schema=other", 3)
	if err != nil || c.ConnConfig.RuntimeParams["search_path"] != "other" || c.MaxConns != 3 {
		t.Errorf("schema or size lost: %v", err)
	}
	for _, bad := range []string{"", "mysql://u:hunter2@h/x", "postgresql://u:hunter2@h:port/x"} {
		if _, err := parse(bad, 0); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
