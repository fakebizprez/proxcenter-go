package client

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"
)

const (
	registries = kubernetes + "/registries"
	targets    = kubernetes + "/backup-targets"
)

// storeWords says why a registry or a bucket cannot be used.
var storeWords = map[string]string{
	"auth_failed":  "It refuses the user name or the password.",
	"not_found":    "It is not there.",
	"wrong_region": "The bucket is in another region.",
	"unreachable":  "It does not answer.",
	"timeout":      "It takes too long to answer.",
	"tls":          "Its certificate is not trusted.",
	"blocked":      "This address must not be used.",
	"bad_response": "It gives an answer that makes no sense.",
	"too_large":    "It answers with too much.",
	"invalid_url":  "The address is not valid. It starts with https.",

	"name_taken": "Something with this name is there already.",
}

// ofStore turns the codes of a store into sentences.
func ofStore(err error) error {
	var e *Error
	if errors.As(err, &e) && storeWords[e.Message] != "" {
		e.Message = storeWords[e.Message]
		return err
	}
	return inWords(err)
}

// Registry is a place images come from.
type Registry struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Kind      string     `json:"kind"` // generic, harbor, gitlab, ghcr or dockerhub
	Address   string     `json:"apiUrl"`
	Host      string     `json:"registryHost"`
	Namespace string     `json:"namespace"` // group, organization or user
	User      string     `json:"username"`
	HasSecret bool       `json:"hasSecret"`
	HasCA     bool       `json:"hasCa"`
	Insecure  bool       `json:"insecureSkipTlsVerify"`
	Checked   *time.Time `json:"lastCheckAt"`
	OK        *bool      `json:"lastCheckOk"`
	Problem   string     `json:"lastCheckError"`
}

func (r Registry) worded() Registry {
	if r.Problem != "" {
		r.Problem = cmp.Or(storeWords[r.Problem], said(r.Problem))
	}
	return r
}

// Registries lists the registries.
func (c *Client) Registries(ctx context.Context) ([]Registry, error) {
	a, err := kubeGet[struct{ Registries []Registry }](ctx, c, registries)
	for i, r := range a.Registries {
		a.Registries[i] = r.worded()
	}
	return a.Registries, err
}

// SaveRegistry adds a registry, or changes the one with its id, and tries it. An
// empty secret and an empty certificate keep those the server has.
func (c *Client) SaveRegistry(ctx context.Context, r Registry, secret, ca string) (Registry, error) {
	method, path := http.MethodPost, registries
	if r.ID != "" {
		method, path = http.MethodPatch, registry(r.ID)
	}
	a, err := Send[struct{ Registry Registry }](ctx, c, method, path, map[string]any{"name": r.Name, "kind": r.Kind, "apiUrl": r.Address, "registryHost": r.Host, "namespace": r.Namespace,
		"username": r.User, "secret": secret, "caDataPem": ca, "keepCa": ca == "", "insecureSkipTlsVerify": r.Insecure})
	return a.Registry.worded(), ofStore(err)
}

func registry(id string) string { return registries + "/" + url.PathEscape(id) }

// CheckRegistry tries a registry again.
func (c *Client) CheckRegistry(ctx context.Context, id string) (Registry, error) {
	a, err := Send[struct{ Registry Registry }](ctx, c, http.MethodPost, registry(id)+"/check", nil)
	return a.Registry.worded(), ofStore(err)
}

// DeleteRegistry forgets a registry. Its images and the logins in clusters stay.
func (c *Client) DeleteRegistry(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, registry(id), nil)
	return ofStore(err)
}

// RegistryImage is an image of a registry, or a version of one.
type RegistryImage struct {
	Name string `json:"name"`
	Ref  string `json:"ref"` // names it to the registry
}

func (c *Client) images(ctx context.Context, path string) ([]RegistryImage, error) {
	a, err := Send[struct{ Items []RegistryImage }](ctx, c, http.MethodGet, path, nil)
	return a.Items, ofStore(err)
}

// RegistryImages lists the images of a registry.
func (c *Client) RegistryImages(ctx context.Context, id string) ([]RegistryImage, error) {
	return c.images(ctx, registry(id)+"/repositories")
}

// ImageVersions lists the versions of an image.
func (c *Client) ImageVersions(ctx context.Context, id string, i RegistryImage) ([]RegistryImage, error) {
	return c.images(ctx, asking(registry(id)+"/tags", "ref", i.Ref))
}

// PullSecret is the login of a registry in a namespace, with which its nodes get
// images.
type PullSecret struct {
	Cluster     string   `json:"clusterId"`
	ClusterName string   `json:"clusterName"`
	Namespace   string   `json:"namespace"`
	Name        string   `json:"name"`
	Accounts    []string `json:"serviceAccounts"`
	Current     bool     `json:"current"` // it has the password of now
}

// PullSecrets lists where the login of a registry is.
func (c *Client) PullSecrets(ctx context.Context, id string) ([]PullSecret, error) {
	a, err := Send[struct {
		Secrets []PullSecret `json:"items"`
	}](ctx, c, http.MethodGet, registry(id)+"/pull-secrets", nil)
	return a.Secrets, ofStore(err)
}

// SharePull writes the login of a registry into a namespace. account is the service
// account whose pods use it without asking, or empty.
func (c *Client) SharePull(ctx context.Context, registry string, s PullSecret, account string) error {
	return kubeDo(ctx, c, http.MethodPost, under(s.Cluster, "/pull-secrets"), map[string]string{"registryId": registry, "namespace": s.Namespace, "name": s.Name, "serviceAccount": account})
}

// DeletePull takes the login out of a namespace.
func (c *Client) DeletePull(ctx context.Context, s PullSecret) error {
	return kubeDo(ctx, c, http.MethodDelete, asking(under(s.Cluster, "/pull-secrets"), "namespace", s.Namespace, "name", s.Name), nil)
}

// BackupTarget is a bucket that backups of clusters go to.
type BackupTarget struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Endpoint   string   `json:"endpoint"`
	Bucket     string   `json:"bucket"`
	Region     string   `json:"region"`
	Folder     string   `json:"folder"`
	Insecure   bool     `json:"insecure"` // without encryption
	SkipVerify bool     `json:"skipTlsVerify"`
	Key        string   `json:"accessKey"`
	Clusters   []string `json:"clusters,omitempty"` // that use it
}

// BackupTargets lists the buckets.
func (c *Client) BackupTargets(ctx context.Context) ([]BackupTarget, error) {
	a, err := kubeGet[struct{ Targets []BackupTarget }](ctx, c, targets)
	return a.Targets, err
}

// fields are the words for what is wrong in a target.
var fields = map[string]string{"name": "This name cannot be used.", "endpoint": "The address is a name or an IP address, with a port if it needs one.", "bucket": "The name of the bucket is not valid.",
	"folder": "The folder is not valid.", "region": "The region is not valid.", "accessKey": "Enter the access key.", "secretKey": "Enter the secret key. It is asked again when the address changes."}

func ofTarget(err error) error {
	var e *Error
	if errors.As(err, &e) {
		var body struct{ Field string }
		_ = json.Unmarshal(e.Body, &body)
		if fields[body.Field] != "" {
			e.Message = fields[body.Field]
			return err
		}
	}
	return ofStore(err)
}

type withSecret struct {
	BackupTarget
	Secret string `json:"secretKey"`
}

// SaveTarget adds a bucket, or changes the one with its id. An empty secret keeps
// the one the server has.
func (c *Client) SaveTarget(ctx context.Context, t BackupTarget, secret string) error {
	method, path := http.MethodPost, targets
	if t.ID != "" {
		method, path = http.MethodPatch, targets+"/"+url.PathEscape(t.ID)
	}
	t.Clusters = nil
	_, err := Send[struct{}](ctx, c, method, path, withSecret{t, secret})
	return ofTarget(err)
}

// TryTarget tries a bucket before it is saved.
func (c *Client) TryTarget(ctx context.Context, t BackupTarget, secret string) error {
	t.Clusters = nil
	a, err := Send[struct {
		OK   bool
		Code string
	}](ctx, c, http.MethodPost, targets+"/test", withSecret{t, secret})
	if err != nil {
		return ofTarget(err)
	}
	if !a.OK {
		return errors.New(cmp.Or(storeWords[a.Code], said(a.Code)))
	}
	return nil
}

// DeleteTarget forgets a bucket, which keeps what is in it.
func (c *Client) DeleteTarget(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, targets+"/"+url.PathEscape(id), nil)
	return ofTarget(err)
}
