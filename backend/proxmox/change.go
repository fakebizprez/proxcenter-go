package proxmox

import (
	"context"
	"net/http"
)

type changeKey struct{}

// OnChange returns a context whose requests call f when they changed something
// or may have: one that was done, and one for which MaybeDone is true. A read
// and a refusal say nothing. f may be called from several goroutines, also long
// after the work that made the context has ended. What goes through Transport,
// such as an upload, is not seen.
func OnChange(ctx context.Context, f func()) context.Context {
	return context.WithValue(ctx, changeKey{}, f)
}

// tell calls the listener of ctx, if there is one, once a request was answered
// with a status or failed with err.
func (q *call) tell(ctx context.Context, status int, err error) {
	f, _ := ctx.Value(changeKey{}).(func())
	if f == nil || q.read() {
		return
	}
	if status >= http.StatusOK && status < http.StatusMultipleChoices || MaybeDone(err) {
		f()
	}
}
