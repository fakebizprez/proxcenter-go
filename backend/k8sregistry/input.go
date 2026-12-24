package k8sregistry

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// The kinds of a registry.
const (
	generic   = "generic"
	harbor    = "harbor"
	gitlab    = "gitlab"
	ghcr      = "ghcr"
	dockerHub = "dockerhub"
)

// hosted are the kinds with one address for everyone.
var hosted = map[string][2]string{
	dockerHub: {"https://hub.docker.com", hubHost},
	ghcr:      {"https://api.github.com", "ghcr.io"},
}

var (
	hostName        = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?$`)
	plainNamespace  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,254}$`)
	gitlabNamespace = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)
)

// input is a registry as a request describes it.
type input struct {
	Name string
	remote
	// keepsSecret reports that the request brings no secret and does not ask to
	// take the stored one away.
	keepsSecret bool
}

func length(s string) int { return len(utf16.Encode([]rune(s))) }

// parse reads the body of a request. stored is the registry it changes, or nil
// for a new one. A field the kind has no use for is dropped.
func parse(body k8s.Object, stored *registry) (*input, error) {
	bad := func(code string) (*input, error) { return nil, api.Refuse(http.StatusBadRequest, code) }
	text := func(field string) string { s, _ := body[field].(string); return strings.TrimSpace(s) }
	in := &input{Name: text("name")}
	in.Kind = text("kind")
	if in.Name == "" || length(in.Name) > 64 {
		return bad("invalid_name")
	}
	if !slices.Contains([]string{generic, harbor, gitlab, ghcr, dockerHub}, in.Kind) {
		return bad("invalid_kind")
	}
	fixed, isHosted := hosted[in.Kind]
	if isHosted {
		in.URL, in.Host = fixed[0], fixed[1]
	} else {
		origin, path, err := proxmox.SplitURL(text("apiUrl"))
		if err != nil || !strings.HasPrefix(origin, "https://") {
			return bad(badURL)
		}
		in.URL, in.Host = origin+strings.TrimRight(path, "/"), strings.TrimPrefix(origin, "https://")
		if in.Kind == gitlab {
			in.Host = normalHost(text("registryHost"))
		}
		if !hostName.MatchString(in.Host) {
			return bad("invalid_host")
		}
	}
	switch ns := text("namespace"); in.Kind {
	case gitlab:
		if len(ns) > 255 || !gitlabNamespace.MatchString(ns) {
			return bad("invalid_namespace")
		}
		in.Namespace = &ns
	case ghcr, dockerHub:
		if ns = strings.ToLower(ns); !plainNamespace.MatchString(ns) {
			return bad("invalid_namespace")
		}
		in.Namespace = &ns
	}
	in.Username = nullable(text("username"))
	in.Secret, _ = body["secret"].(string)
	if length(deref(in.Username)) > 255 || length(in.Secret) > 4096 {
		return bad("invalid_credentials")
	}
	if stored != nil && in.Secret == "" && body["clearSecret"] != true {
		in.keepsSecret, in.Secret = true, stored.Secret
	}
	if in.Kind == ghcr && in.Secret == "" {
		return bad("secret_required")
	}
	if isHosted {
		return in, nil
	}
	in.Insecure = body["insecureSkipTlsVerify"] == true
	switch ca := text("caDataPem"); {
	case ca != "" && !(strings.Contains(ca, "-----BEGIN CERTIFICATE-----") && strings.Contains(ca, "-----END CERTIFICATE-----")):
		return bad("invalid_ca")
	case ca == "" && stored != nil && body["keepCa"] == true:
		in.CA = stored.CA
	default:
		in.CA = nullable(ca)
	}
	return in, nil
}
