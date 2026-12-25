package servertest

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/secret"
)

// AuditedKube starts a stand-in for a Kubernetes cluster, and returns the SQL that
// gives it to the provider under the id and name “shop”.
func AuditedKube(t *testing.T) (*k8stest.Server, string) {
	t.Helper()
	s := k8stest.New(t)
	keys, err := secret.NewKeyring(appSecret, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := keys.Encrypt(k8stest.Token)
	if err != nil {
		t.Fatal(err)
	}
	return s, fmt.Sprintf(`INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, ca_data_pem, tls_server_name, credential_enc, credential_type, updated_at)
		VALUES ('shop', 'default', 'shop', '%s', '%s', 'example.com', '%s', 'token', now())`, s.URL, s.CA(), sealed)
}

// Printer makes the server of the test able to make PDF files. They hold the
// page they were made of.
func Printer(t *testing.T) {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if page, err := io.ReadAll(r.Body); err == nil && r.URL.Path == "/render" {
			_, _ = io.Copy(w, strings.NewReader("%PDF-1.7 "+string(page)))
		}
	}))
	t.Cleanup(s.Close)
	t.Setenv("PROXCENTER_REPORTING_URL", s.URL)
}
