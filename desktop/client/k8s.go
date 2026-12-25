package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const kubernetes = "/api/v1/k8s"

// k8sWords says in words what the codes of the Kubernetes routes mean. Other
// texts of the server are for people already.
var k8sWords = map[string]string{
	"k8s_cluster_unreachable": "The cluster does not answer. Check its address and that the server can reach it.",
	"k8s_nodes_uncountable":   "The cluster refuses this credential.",
	"cluster unreachable":     "The cluster does not answer, or it does not have what was asked.",
	"cluster_unreachable":     "The cluster does not answer.",
	"unreachable":             "The cluster does not answer.",
	"cluster":                 "The cluster refused the change.",
	"auth_failed":             "The cluster refuses the credential ProxCenter has for it.",
	"forbidden":               "Your rights, or those ProxCenter has in the cluster, do not allow this.",
	"not found":               "It is not there any more.",
	"not_found":               "It is not there.",
	"invalid name":            "This name cannot be used.",
	"invalid_name":            "This name cannot be used. Take small letters, digits and hyphens.",
	"invalid_request":         "The server does not take these values.",
	"name_taken":              "This name is taken.",
	"conflict":                "Something with this name is there already, or someone else changed it. Read it again.",

	"invalid yaml":                 "This is no kubeconfig.",
	"empty":                        "Enter a kubeconfig.",
	"too large":                    "The kubeconfig is too large.",
	"no contexts":                  "The kubeconfig has no context.",
	"unknown context":              "The kubeconfig does not have this context.",
	"incomplete context":           "The context names a cluster or a user that the kubeconfig does not have.",
	"server must be https":         "The address must start with https.",
	"proxy-url not allowed":        "It must not go through a proxy.",
	"unsupported auth field: exec": "It must not run a program to sign in. Use a token of a service account.",
	"insecure-skip-tls-verify requires explicit opt-in":                  "It does not check the certificate of the cluster. Allow that below if you trust the network.",
	"no supported credential (token or client cert) found":               "It has neither a token nor a client certificate.",
	"CA file reference not allowed (use certificate-authority-data)":     "The certificate authority must be in the text, not in a file.",
	"ambiguous credential (provide exactly one of token or client cert)": "It has both a token and a client certificate. Leave one out.",

	"invalid_yaml":          "This is not valid YAML.",
	"too_large":             "This is too large.",
	"not_an_object":         "This is no Kubernetes object.",
	"too_many":              "These are too many objects at once.",
	"not_one_object":        "Change one object at a time.",
	"other_object":          "The kind, the name and the namespace must stay as they are.",
	"out_of_project":        "Your project does not have this namespace.",
	"read_only_namespace":   "This namespace belongs to the system and cannot be changed here.",
	"pod_security":          "The project does not allow pods with these rights.",
	"service_type":          "The project does not allow this kind of service.",
	"member_read_only":      "Members of a project can only read this.",
	"pod_access_disabled":   "Terminals of pods are switched off for this server.",
	"shell_not_found":       "The container does not have this shell.",
	"container_not_running": "The container is not running.",
	"container_not_found":   "The pod does not have this container.",
	"invalid_target":        "Choose a pod and a container.",

	"kyverno_not_installed":      "Kyverno, which checks the rules, was not installed by ProxCenter in this cluster.",
	"identity_unknown":           "The cluster does not say who ProxCenter is there, so the rules could lock it out.",
	"fail_closed_needs_replicas": "Kyverno must run three times in the cluster before it may refuse what it cannot check.",
	"incomplete":                 "A rule that is on misses its values.",
	"invalid_cidr":               "This is no network such as 10.0.0.0/24.",
	"invalid_ports":              "The ports must be numbers from 1 to 65535.",
	"invalid_preset":             "Choose what the policy allows.",
	"protected":                  "This namespace belongs to the system and cannot be changed here.",
	"not_in_project":             "This namespace is in no project.",
	"no_ingress_controller":      "No ingress controller was found in the cluster.",
	"foreign_policy":             "A policy with this name was not made here. It stays as it is.",
	"not_removable":              "Only policies that were made here can be deleted here.",

	"velero_absent":         "Velero is not installed in this cluster.",
	"velero_foreign":        "This Velero was not installed by ProxCenter, so it is only shown.",
	"backup_busy":           "The backup is still being written or deleted.",
	"backup_not_found":      "The backup is not there any more.",
	"backup_not_restorable": "Nothing can be restored from this backup.",
	"schedule_not_found":    "The schedule is not there any more.",
	"schedule_exists":       "A schedule with this name is there already.",
	"already_exists":        "Something with this name is there already.",

	"invalid_quota":        "The limits are not valid. Use values such as 4, 500m or 8Gi.",
	"invalid_description":  "The description is too long.",
	"in_other_project":     "The namespace belongs to another project.",
	"project_not_found":    "The project is not there any more.",
	"project_pod_security": "Namespaces of a project keep the level of safety the project sets.",
	"isolation_off":        "The project does not separate its network.",
	"policy_sync_failed":   "The change is saved, but the cluster did not take all network rules yet.",

	"disabled":            "Access with kubectl is switched off for this cluster.",
	"two_factor_required": "Set up a second factor for your account first.",
	"https_required":      "The server needs an address with https before it can pass on kubectl.",
	"limited":             "An administrator limited your kubectl access.",
	"no_rights":           "Your roles give you no rights in this cluster.",
	"no_access":           "This account has no kubectl access.",
	"no_token":            "There is no such access any more.",
	"session_required":    "Sign in with your own account for this.",
	"not_active":          "This access has ended already.",
	"invalid_ttl":         "An access lasts from 1 to 24 hours.",
	"invalid_retention":   "Ended sessions stay listed from 1 to 365 days.",

	"impersonate_forbidden": "The account ProxCenter uses in the cluster may not act for other users there.",

	"invalid_kind":            "Choose another kind.",
	"invalid_host":            "The address of the registry is not valid.",
	"invalid_namespace":       "The namespace is not valid.",
	"invalid_credentials":     "The user name or the password is not valid.",
	"invalid_ca":              "This is no certificate in PEM form.",
	"invalid_service_account": "The service account is not valid.",
	"invalid_registry":        "Choose a registry.",
	"secret_required":         "Enter the password or the token.",
	"no_credentials":          "The registry has no password to share.",
	"in_use":                  "A cluster still keeps its backups there.",
	"invalid_connection":      "Choose another Proxmox connection.",

	"invalid_currency": "This currency is not known.",
	"invalid_rates":    "The prices must be numbers, and not all zero.",
	"invalid_period":   "This time is not possible.",
	"invalid_limit":    "This limit is not possible.",
	"invalid_settings": "These settings are not possible.",
	"invalid_release":  "This is not a Helm release.",
	"invalid_revision": "This version is not there.",
	"not_installed":    "It is not installed in the cluster.",
	"user_not_found":   "This user is not there any more.",
}

// errPassword is no error of the session, although the server answers 401.
var errPassword = errors.New("The password or the code is wrong.") //nolint:staticcheck // a sentence for the user

func said(text string) string {
	if words := k8sWords[text]; words != "" {
		return words
	}
	if strings.Contains(text, " ") { // a text of the server, without a full stop
		text = strings.ToUpper(text[:1]) + strings.TrimRight(text[1:], ".") + "."
	}
	return text
}

// inWords turns the codes of an error into sentences.
func inWords(err error) error {
	var e *Error
	if !errors.As(err, &e) {
		return err
	}
	var body struct {
		Error, Message, Code any
		Rejections           []string
	}
	_ = json.Unmarshal(e.Body, &body)
	if body.Error == "reauth_failed" {
		return errPassword
	}
	if code, _ := body.Error.(string); code != "" {
		if words := inDetail(code, e.Body); words != "" {
			e.Message = words
			return err
		}
	}
	if len(body.Rejections) > 0 {
		words := make([]string, len(body.Rejections))
		for i, r := range body.Rejections {
			words[i] = said(r)
		}
		e.Message = strings.Join(words, " ")
		return err
	}
	if e.Message = said(e.Message); strings.HasPrefix(e.Message, "Permission denied") { // with the name of the right
		e.Message = "Your roles do not allow this."
	}
	for _, code := range []any{body.Code, body.Error, body.Message} {
		if text, _ := code.(string); k8sWords[text] != "" {
			e.Message = k8sWords[text]
			if more, _ := body.Message.(string); more != "" && more != text { // where in the YAML, for example
				e.Message += " " + said(more)
			}
			break
		}
	}
	return err
}

// kube is Send with sentences for errors.
func kube[T any](ctx context.Context, c *Client, method, path string, body any) (T, error) {
	out, err := Send[T](ctx, c, method, path, body)
	return out, inWords(err)
}

func kubeGet[T any](ctx context.Context, c *Client, path string) (T, error) {
	return kube[T](ctx, c, http.MethodGet, path, nil)
}

func kubeDo(ctx context.Context, c *Client, method, path string, body any) error {
	_, err := kube[struct{}](ctx, c, method, path, body)
	return err
}

// under is a path below a cluster. Each name is escaped.
func under(cluster, path string, names ...string) string {
	out := kubernetes + "/clusters/" + url.PathEscape(cluster) + path
	for _, name := range names {
		out += "/" + url.PathEscape(name)
	}
	return out
}

// asking writes the query of a path from pairs, without the empty ones.
func asking(path string, pairs ...string) string {
	q := url.Values{}
	for i := 0; i < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			q.Set(pairs[i], pairs[i+1])
		}
	}
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

// Kube is a Kubernetes cluster.
type Kube struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Distro     string     `json:"distro"`
	Source     string     `json:"source"` // imported or deployed
	Server     string     `json:"apiServerUrl"`
	Credential string     `json:"credentialType"`
	Version    string     `json:"version"`
	State      string     `json:"healthState"`
	Asked      *time.Time `json:"lastHealthAt"`
	Problem    string     `json:"lastErrorMessage"`
	Insecure   bool       `json:"insecureSkipTlsVerify"`
	Health     struct {
		Ready *int `json:"nodesReady"`
		Total *int `json:"nodesTotal"`
	} `json:"healthDetail"`
	// Pods is how many pods it has. nil is not known.
	Pods *int `json:"-"`
}

// Kubes lists the Kubernetes clusters, with the numbers of their pods.
func (c *Client) Kubes(ctx context.Context) ([]Kube, error) {
	a, err := kubeGet[struct{ Clusters []Kube }](ctx, c, kubernetes+"/clusters")
	if err != nil || len(a.Clusters) == 0 {
		return nil, err
	}
	// Without the numbers the list is still useful.
	n, err := kubeGet[struct {
		Counts map[string]struct{ Pods *int }
	}](ctx, c, kubernetes+"/clusters/counts")
	if SignedOut(err) {
		return nil, err
	}
	for i := range a.Clusters {
		a.Clusters[i].Pods = n.Counts[a.Clusters[i].ID].Pods
	}
	return a.Clusters, nil
}

// CheckKube asks a cluster how it is.
func (c *Client) CheckKube(ctx context.Context, id string) (Kube, error) {
	a, err := kubeGet[struct{ Cluster Kube }](ctx, c, under(id, "?refresh=1"))
	return a.Cluster, err
}

// TokenConfig is a kubeconfig for a token of a service account. ca is the
// certificate authority of the cluster in PEM form, or "" for one that a public
// authority vouches for.
func TokenConfig(server, token, ca string, insecure bool) string {
	type named map[string]any
	at := named{"server": strings.TrimSpace(server)}
	if insecure {
		at["insecure-skip-tls-verify"] = true
	} else if ca = strings.TrimSpace(ca); ca != "" {
		at["certificate-authority-data"] = base64.StdEncoding.EncodeToString([]byte(ca + "\n"))
	}
	raw, _ := json.Marshal(named{
		"apiVersion": "v1", "kind": "Config", "current-context": "proxcenter",
		"clusters": []any{named{"name": "proxcenter", "cluster": at}},
		"users":    []any{named{"name": "proxcenter", "user": named{"token": strings.TrimSpace(token)}}},
		"contexts": []any{named{"name": "proxcenter", "context": named{"cluster": "proxcenter", "user": "proxcenter"}}},
	})
	return string(raw) // JSON is YAML too
}

// KubeCheck is what a kubeconfig leads to.
type KubeCheck struct {
	Contexts []string
	Preview  struct {
		Server     string `json:"apiServerUrl"`
		Credential string `json:"credentialType"`
		Context    string `json:"contextName"`
	} `json:"sanitizedPreview"`
	Answer struct {
		State   string `json:"state"`
		Version string `json:"version"`
		Ready   int    `json:"nodesReady"`
		Total   *int   `json:"nodesTotal"`
		Error   string `json:"errorMessage"`
	} `json:"connectivity"`
}

// Problem says why the cluster cannot be added, or "".
func (k KubeCheck) Problem() string {
	if k.Answer.Error == "" {
		return ""
	}
	return said(k.Answer.Error)
}

// CheckConfig tries a kubeconfig and stores nothing. Without a context it takes
// the first one.
func (c *Client) CheckConfig(ctx context.Context, config, name string, insecure bool) (KubeCheck, error) {
	path, body := kubernetes+"/clusters/validate", map[string]any{"kubeconfig": config, "context": name, "allowInsecure": insecure}
	if name == "" {
		found, err := kube[KubeCheck](ctx, c, http.MethodPost, path, map[string]any{"kubeconfig": config})
		if err != nil {
			return found, err
		}
		body["context"] = found.Contexts[0]
	}
	return kube[KubeCheck](ctx, c, http.MethodPost, path, body)
}

// AddKube adds a cluster and returns its id.
func (c *Client) AddKube(ctx context.Context, name, config, context string, insecure bool) (string, error) {
	a, err := kube[struct{ ID string }](ctx, c, http.MethodPost, kubernetes+"/clusters", map[string]any{"name": name, "kubeconfig": config, "context": context, "allowInsecure": insecure})
	return a.ID, err
}

// RenameKube gives a cluster another name in ProxCenter.
func (c *Client) RenameKube(ctx context.Context, id, name string) error {
	return kubeDo(ctx, c, http.MethodPatch, under(id, ""), map[string]any{"name": name})
}

// ReplaceConfig gives a cluster another credential.
func (c *Client) ReplaceConfig(ctx context.Context, id, config, context string, insecure bool) error {
	return kubeDo(ctx, c, http.MethodPatch, under(id, ""), map[string]any{"kubeconfig": config, "context": context, "allowInsecure": insecure})
}

// Leftovers is what a removed cluster leaves behind, with commands that clean
// it up by hand.
type Leftovers struct {
	Items           []string
	Commands        []string
	ClusterCommands []string
}

// RemoveKube forgets a cluster, which keeps running. With machines, it destroys those
// that ProxCenter made for it, which takes a while.
func (c *Client) RemoveKube(ctx context.Context, id string, machines bool) (Leftovers, error) {
	path := under(id, "")
	if machines {
		path += "?destroyNodes=true"
	}
	a, err := sendWithin[struct{ Leftovers Leftovers }](ctx, c, 15*time.Minute, http.MethodDelete, path, nil)
	return a.Leftovers, inWords(err)
}
