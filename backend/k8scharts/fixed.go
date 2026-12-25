package k8scharts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8shelm"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
)

// Fixed is a chart that is part of this program, for an add-on.
type Fixed struct {
	Archive            []byte
	SHA256             string
	Namespace, Release string
	// Privileged says that its pods need more than Kubernetes gives by default.
	Privileged bool
}

// Chart reads the chart.
func (f Fixed) Chart() (*Chart, error) {
	if sum := sha256.Sum256(f.Archive); hex.EncodeToString(sum[:]) != f.SHA256 {
		return nil, errors.New("the chart in this program is damaged")
	}
	return Load(f.Archive)
}

// Put installs the chart, or brings the release to these values. It also gets a
// release out of the state in which a stopped server left it, so the caller must
// hold the lock of the add-on. It returns the manifest.
func (f Fixed) Put(r *k8sruns.Run, client *k8s.Client, values map[string]any) (manifest string, err error) {
	ctx := r.Through()
	chart, err := f.Chart()
	if err != nil {
		return "", err
	}
	if err := f.Space(ctx, client); err != nil {
		return "", err
	}
	to := f.release(r, client)
	now, err := k8shelm.Newest(ctx, client, f.Namespace, f.Release)
	if err != nil && !k8s.IsNotFound(err) {
		return "", err
	}
	status := k8s.Text(now, "info", "status")
	switch {
	case err != nil:
	case status == "pending-install" || status == "uninstalling" || status == "uninstalled":
		r.Say("An earlier attempt did not end. It is taken away first.")
		if _, err := to.Uninstall(false); err != nil {
			return "", err
		}
		now = nil
	case strings.HasPrefix(status, "pending-"):
		r.Say("An earlier change did not end. The release goes back to the revision before it.")
		if err := to.Rollback(0); err != nil {
			return "", err
		}
	}
	// Helm leaves the CRDs of a chart alone when it upgrades.
	for _, crd := range chart.CRDObjects() {
		docs, err := k8s.ParseYAML(string(crd.File.Data))
		if err != nil {
			return "", err
		}
		for _, d := range docs {
			if _, err := client.Do(ctx, k8s.Request{Method: http.MethodPatch, Path: k8s.Path("/apis/apiextensions.k8s.io/v1/customresourcedefinitions", k8s.Name(d)),
				Query: url.Values{"fieldManager": {"proxcenter"}, "force": {"true"}}, Body: d, Type: k8s.ApplyPatch}); err != nil {
				return "", err
			}
		}
	}
	r.Say("%s %s", chart.Metadata.Name, chart.Metadata.Version)
	if now == nil {
		return to.Install(ctx, chart, values, false)
	}
	return to.Upgrade(ctx, chart, values)
}

func (f Fixed) release(r *k8sruns.Run, client *k8s.Client) Release {
	return Release{Client: client, Namespace: f.Namespace, Name: f.Release, Warn: func(text string) { r.Warn("The cluster warns: %s", text) }}
}

// Remove uninstalls the release. One that is not there is fine.
func (f Fixed) Remove(r *k8sruns.Run, client *k8s.Client) error {
	_, err := k8shelm.Newest(r.Through(), client, f.Namespace, f.Release)
	if k8s.IsNotFound(err) {
		r.Say("There is no release “%s” any more.", f.Release)
		return nil
	}
	if err != nil {
		return err
	}
	stays, err := f.release(r, client).Uninstall(false)
	if stays = strings.TrimSpace(stays); err == nil && stays != "" {
		r.Warn("%s", stays)
	}
	return err
}

// Space makes the namespace, or gives it what the pods need.
func (f Fixed) Space(ctx context.Context, client *k8s.Client) error {
	labels := k8s.Object{k8s.ManagedBy: "proxcenter"}
	if f.Privileged {
		for _, mode := range []string{"enforce", "audit", "warn"} {
			labels["pod-security.kubernetes.io/"+mode] = "privileged"
		}
	}
	body := k8s.Object{"apiVersion": "v1", "kind": "Namespace", "metadata": k8s.Object{"name": f.Namespace, "labels": labels}}
	_, err := client.Send(ctx, http.MethodPost, "/api/v1/namespaces", body, "")
	if k8s.Code(err) == k8s.Conflict {
		_, err = client.Send(ctx, http.MethodPatch, k8s.Path("/api/v1/namespaces", f.Namespace), k8s.Object{"metadata": k8s.Object{"labels": labels}}, k8s.MergePatch)
	}
	return err
}

// Manifest returns what the release has in the cluster now.
func (f Fixed) Manifest(ctx context.Context, client *k8s.Client) (string, error) {
	now, err := k8shelm.Newest(ctx, client, f.Namespace, f.Release)
	return k8s.Text(now, "manifest"), err
}
