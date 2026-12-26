package edge

import (
	"io"
	"net/http"
	"time"
)

// leastSpeed is how many bytes a second a client has to send, once its patience is used
// up.
const leastSpeed = 1 << 10

// inTime ends the connection of a client that begins a body and does not go on with it.
// Otherwise anybody could hold as many connections as there are files for, without an
// account. Node ends a request after five minutes, which also ends long uploads. Here a
// body has some seconds, and each KiB that arrives buys one more. Only the time in which
// the server waits for the client counts, not that of its own work.
func (e *Edge) inTime(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 0 {
			b := &body{ReadCloser: r.Body, conn: http.NewResponseController(w), left: e.patience}
			// Also when nobody reads it: the server itself does that at the end.
			_ = b.conn.SetReadDeadline(time.Now().Add(b.left))
			r.Body = b
		}
		next.ServeHTTP(w, r)
	})
}

type body struct {
	io.ReadCloser
	conn *http.ResponseController
	left time.Duration
}

func (b *body) Read(p []byte) (int, error) {
	start := time.Now()
	_ = b.conn.SetReadDeadline(start.Add(b.left))
	n, err := b.ReadCloser.Read(p)
	b.left += time.Duration(n)*time.Second/leastSpeed - time.Since(start)
	if err == io.EOF {
		// From here on the server listens whether the client is still there, and an answer
		// may take as long as it wants.
		_ = b.conn.SetReadDeadline(time.Time{})
	}
	return n, err
}
