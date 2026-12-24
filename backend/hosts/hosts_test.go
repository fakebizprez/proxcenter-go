package hosts

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// A list of tags is stored with commas, as String(tags) writes it in Node.
func TestTagsAsAList(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k, `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c1', 'lab', 'pve', 'https://192.0.2.1', '', now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`)
	c := apitest.Call(t, k, `{"connectionId": "c1", "node": "pve1", "tags": ["a", "b"]}`)
	if err := tag(c); err != nil {
		t.Fatal(err)
	}
	if got := c.W.(*httptest.ResponseRecorder).Body.String(); !strings.Contains(got, `"tags":"a,b"`) {
		t.Errorf("got %s", got)
	}
}
