package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
)

const (
	dialTime = 30 * time.Second
	pingTime = 30 * time.Second
	maxFrame = 32 << 20
)

// connect opens a WebSocket of the server.
func (c *Client) connect(ctx context.Context, path string) (*websocket.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTime)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(c.base.String(), "http")+path, &websocket.DialOptions{HTTPClient: c.http, Subprotocols: []string{"binary"}})
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(maxFrame)
	return conn, nil
}

// ended words why a console is over. nil is a usual end.
func ended(err error) error {
	var closed websocket.CloseError
	switch {
	case !errors.As(err, &closed):
		return err
	case closed.Code == websocket.StatusNormalClosure || closed.Code == websocket.StatusNoStatusRcvd || closed.Code == websocket.StatusGoingAway:
		return io.EOF
	case closed.Reason != "":
		return errors.New(closed.Reason)
	}
	return fmt.Errorf("the console ended with code %d", closed.Code)
}

// Shell is the shell of a node.
type Shell struct {
	conn *websocket.Conn
	ctx  context.Context
	stop context.CancelFunc
	rest []byte
}

// OpenShell opens a shell on a node. ctx is only for opening it.
func (c *Client) OpenShell(ctx context.Context, cluster, node string) (*Shell, error) {
	a, err := Send[data[struct {
		ID string `json:"sessionId"`
	}]](ctx, c, http.MethodPost, "/api/v1/connections/"+url.PathEscape(cluster)+"/nodes/"+url.PathEscape(node)+"/terminal", nil)
	if err != nil {
		return nil, err
	}
	conn, err := c.connect(ctx, "/ws/shell/"+url.PathEscape(a.Data.ID))
	if err != nil {
		return nil, err
	}
	s := &Shell{conn: conn}
	s.ctx, s.stop = context.WithCancel(context.Background())
	go func() { // Proxmox ends a shell that is quiet for long
		tick := time.NewTicker(pingTime)
		defer tick.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-tick.C:
				if s.send("2") != nil {
					return
				}
			}
		}
	}()
	return s, nil
}

func (s *Shell) send(text string) error {
	return s.conn.Write(s.ctx, websocket.MessageText, []byte(text))
}

// Read reads what the shell prints.
func (s *Shell) Read(p []byte) (int, error) {
	for len(s.rest) == 0 {
		_, data, err := s.conn.Read(s.ctx)
		if err != nil {
			return 0, ended(err)
		}
		s.rest = data
	}
	n := copy(p, s.rest)
	s.rest = s.rest[n:]
	return n, nil
}

// Write types into the shell. Proxmox counts bytes. The web page counts
// characters, which breaks on anything beyond ASCII.
func (s *Shell) Write(p []byte) (int, error) {
	if err := s.send(fmt.Sprintf("0:%d:%s", len(p), p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Resize tells the shell the size of its window.
func (s *Shell) Resize(cols, rows int) error { return s.send(fmt.Sprintf("1:%d:%d:", cols, rows)) }

// Close ends the shell.
func (s *Shell) Close() error {
	err := s.conn.Close(websocket.StatusNormalClosure, "")
	s.stop()
	return err
}

// Screen is the screen of a guest: a connection that speaks VNC.
type Screen struct {
	io.ReadWriteCloser
	Password string
}

// OpenScreen opens the screen of a guest. It ends with ctx.
func (c *Client) OpenScreen(ctx context.Context, r Ref) (*Screen, error) {
	a, err := Send[data[struct {
		ID       string `json:"sessionId"`
		Password string `json:"password"`
	}]](ctx, c, http.MethodPost, r.path()+"/console", nil)
	if err != nil {
		return nil, err
	}
	conn, err := c.connect(ctx, "/ws/console/"+url.PathEscape(a.Data.ID))
	if err != nil {
		return nil, err
	}
	return &Screen{websocket.NetConn(ctx, conn, websocket.MessageBinary), a.Data.Password}, nil
}
