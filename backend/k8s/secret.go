package k8s

import (
	"context"
	"net/http"
)

// ManagedBy is the label of everything ProxCenter makes in a cluster. Its value
// is "proxcenter".
const ManagedBy = "app.kubernetes.io/managed-by"

// Ours reports whether ProxCenter made an object.
func Ours(o any) bool { return Text(o, "metadata", "labels", ManagedBy) == "proxcenter" }

// ErrNotOurs is a conflict with an object that ProxCenter did not make.
var ErrNotOurs = &Error{Status: http.StatusConflict, Message: "an object with this name is there and ProxCenter did not make it"}

// WriteSecret creates a Secret, or replaces the one that ProxCenter made before.
// It labels the Secret as ours, beside the labels it is given, and never replaces one
// of someone else.
func (cl *Client) WriteSecret(ctx context.Context, secret Object) (created bool, err error) {
	secret = Clone(secret)
	secret["apiVersion"], secret["kind"] = "v1", "Secret"
	meta := Map(secret, "metadata")
	labels := Map(meta, "labels")
	if labels == nil {
		labels = Object{}
	}
	labels[ManagedBy] = "proxcenter"
	meta["labels"] = labels
	all := Path("/api/v1/namespaces", Namespace(secret), "secrets")
	have, err := cl.Get(ctx, Path(all, Name(secret)))
	if IsNotFound(err) {
		_, err = cl.Send(ctx, http.MethodPost, all, secret, "")
		return true, err
	}
	if err != nil {
		return false, err
	}
	if !Ours(have) {
		return false, ErrNotOurs
	}
	meta["resourceVersion"] = Text(have, "metadata", "resourceVersion") // refused when it changed meanwhile
	_, err = cl.Send(ctx, http.MethodPut, Path(all, Name(secret)), secret, "")
	return false, err
}
