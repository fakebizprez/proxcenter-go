package k8shelm

import (
	"context"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// List answers with the releases of a cluster. The route is with those that
// change releases.
var List = list

// ErrGone says that there is no such release.
var ErrGone = errGone

// ValidRelease reports whether Helm takes a name for a release.
func ValidRelease(name string) bool { return validRelease(name) }

// Newest reads the newest revision of a release, with every secret in it. Never
// show it.
func Newest(ctx context.Context, client *k8s.Client, namespace, name string) (k8s.Object, error) {
	return newest(ctx, client, namespace, name)
}

// Values returns the values people gave a release, with every secret in them.
func Values(release k8s.Object) k8s.Object { return config(release) }

// Secrets returns the secrets in the values of a release.
func Secrets(release k8s.Object) map[string]bool { return secretsOf(release) }

// ShownManifest hides the secrets of a manifest. ok is false when it cannot be
// read, and then nothing of it may be shown.
func ShownManifest(manifest string, secrets map[string]bool) (text string, ok bool) {
	return redactManifest(manifest, secrets)
}

// Revision reads one revision of a release, with every secret in it.
func Revision(ctx context.Context, client *k8s.Client, namespace, name string, number int) (k8s.Object, error) {
	o, err := read(ctx, client, namespace, "sh.helm.release.v1."+name+".v"+strconv.Itoa(number))
	if err == nil && !isRelease(o, namespace, name) {
		return nil, errGone
	}
	return o, err
}

// WholeManifest is the manifest of a release with that of its hooks.
func WholeManifest(release k8s.Object) string {
	parts := []string{k8s.String(release, "manifest")}
	for _, h := range k8s.Items(release, "hooks") {
		parts = append(parts, k8s.String(h, "manifest"))
	}
	return strings.Join(parts, "\n---\n")
}
