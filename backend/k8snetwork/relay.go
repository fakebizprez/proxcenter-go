package k8snetwork

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/coder/websocket"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
)

const (
	relayPort   = 4245
	latestFlows = 5000
	relayTime   = 15 * time.Second
	relayBytes  = 8 << 20
)

// errRelay says that Hubble Relay gave no flows.
var errRelay = errors.New("Hubble Relay does not answer") //nolint:staticcheck // a name

// tunnel is a connection to a port of a pod through the API server: a WebSocket
// whose messages begin with a channel, 0 for the data and 1 for an error.
type tunnel struct {
	ws    *websocket.Conn
	ctx   context.Context
	rest  []byte
	begun [2]bool // the first message of a channel begins with the port
}

func (t *tunnel) Read(p []byte) (int, error) {
	for len(t.rest) == 0 {
		_, b, err := t.ws.Read(t.ctx)
		if err != nil {
			if websocket.CloseStatus(err) != -1 {
				return 0, io.EOF
			}
			return 0, err
		}
		if len(b) == 0 || b[0] > 1 {
			continue
		}
		channel, data := b[0], b[1:]
		if !t.begun[channel] {
			t.begun[channel], data = true, data[min(2, len(data)):]
		}
		if channel == 1 && len(data) > 0 {
			return 0, errRelay
		}
		t.rest = data
	}
	n := copy(p, t.rest)
	t.rest = t.rest[n:]
	return n, nil
}

func (t *tunnel) Write(p []byte) (int, error) {
	if err := t.ws.Write(t.ctx, websocket.MessageBinary, slices.Concat([]byte{0}, p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t *tunnel) Close() error                     { return t.ws.CloseNow() }
func (t *tunnel) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (t *tunnel) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (t *tunnel) SetDeadline(time.Time) error      { return nil } // the context ends it
func (t *tunnel) SetReadDeadline(time.Time) error  { return nil }
func (t *tunnel) SetWriteDeadline(time.Time) error { return nil }

// readFlows asks a pod of Hubble Relay for the latest flows. The Relay must speak
// without TLS, as it does by default.
func readFlows(ctx context.Context, client *k8s.Client, at *k8sfind.Relay, namespace string) (flows []flow, lost int64, err error) {
	pods, err := client.List(ctx, k8s.Path("/api/v1", "namespaces", at.Namespace, "pods"), url.Values{"labelSelector": {at.Selector}, "limit": {"20"}})
	if err != nil {
		return nil, 0, err
	}
	i := slices.IndexFunc(pods.Items, func(o any) bool {
		return k8s.Text(o, "status", "phase") == "Running" && k8s.At(o, "metadata", "deletionTimestamp") == nil && slices.ContainsFunc(k8s.Items(o, "status", "conditions"), func(c any) bool {
			return k8s.Text(c, "type") == "Ready" && k8s.Text(c, "status") == "True"
		})
	})
	if i < 0 {
		return nil, 0, errRelay
	}
	ctx, cancel := context.WithTimeout(ctx, relayTime)
	defer cancel()
	ws, err := client.Dial(ctx, k8s.Path("/api/v1", "namespaces", at.Namespace, "pods", k8s.Name(pods.Items[i]), "portforward"), url.Values{"ports": {strconv.Itoa(relayPort)}}, "v4.channel.k8s.io")
	if err != nil {
		if code := k8s.Code(err); code == k8s.Forbidden || code == k8s.AuthFailed {
			return nil, 0, &k8s.Error{Status: http.StatusForbidden}
		}
		return nil, 0, errRelay
	}
	ws.SetReadLimit(4 << 20)
	defer func() { _ = ws.CloseNow() }()
	err = call(ctx, &tunnel{ws: ws, ctx: ctx}, "/observer.Observer/GetFlows", askForFlows(latestFlows, namespace), latestFlows+100, func(b []byte) error {
		f, n, err := flowOf(b)
		if f != nil {
			flows = append(flows, *f)
		}
		lost += n
		return err
	})
	if err != nil {
		return nil, 0, errRelay
	}
	return flows, lost, nil
}

// call makes one gRPC call over a connection and gives each message of the answer
// to each. When the time, the size or the number of messages is used up, what came
// until then counts.
func call(ctx context.Context, conn net.Conn, method string, request []byte, most int, each func([]byte) error) error {
	plain := new(http.Protocols)
	plain.SetUnencryptedHTTP2(true)
	t := &http.Transport{Protocols: plain, DisableCompression: true, DialContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}
	defer t.CloseIdleConnections()
	frame := binary.BigEndian.AppendUint32([]byte{0}, uint32(len(request)))
	// The tunnel is inside TLS. The name is never looked up.
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://hubble-relay"+method, bytes.NewReader(append(frame, request...)))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/grpc")
	r.Header.Set("TE", "trailers")
	res, err := t.RoundTrip(r)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return errRelay
	}
	left, body := relayBytes, res.Body
	for n := 0; n < most; n++ {
		var head [5]byte
		_, err := io.ReadFull(body, head[:])
		size := int(binary.BigEndian.Uint32(head[1:]))
		if err == nil {
			if head[0] != 0 { // compressed, which nobody asked for
				return errRelay
			}
			if left -= size + len(head); left < 0 {
				err = errRelay
			}
		}
		var b []byte
		if err == nil {
			b = make([]byte, size)
			_, err = io.ReadFull(body, b)
		}
		if errors.Is(err, io.EOF) {
			status := res.Header.Get("Grpc-Status") // when there is nothing but a status
			if status == "" {
				status = res.Trailer.Get("Grpc-Status")
			}
			if status != "" && status != "0" {
				return errRelay
			}
			return nil
		}
		if err != nil {
			if n > 0 && (ctx.Err() != nil || left < 0) {
				return nil
			}
			return err
		}
		if err := each(b); err != nil {
			return err
		}
	}
	return nil
}
