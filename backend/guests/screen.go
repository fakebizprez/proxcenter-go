package guests

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// screens keeps the last picture of each screen for a moment, because several
// people may watch the same guest.
type screens struct {
	mu       sync.Mutex
	pictures map[guest]picture
	displays map[guest]display
}

type picture struct {
	jpeg []byte
	node string // where the guest ran
	at   time.Time
}

type display struct {
	exists bool
	at     time.Time
}

const (
	pictureFor = 5 * time.Second
	displayFor = time.Minute
)

// noPicture is what the route says when there is no picture.
type noPicture struct {
	Data    any    `json:"data"`
	Reason  string `json:"reason"`
	MovedTo any    `json:"movedTo"`
}

// show answers GET screenshot with a JPEG picture, or with the reason why there
// is none.
func (s *screens) show(c *api.Call) error {
	g := fromPath(c)
	plain := func(status int, reason string) error {
		return c.JSON(status, map[string]any{"data": nil, "reason": reason})
	}
	if g.kind != "qemu" {
		return plain(http.StatusOK, "lxc")
	}
	command, err := nodessh.ScreenshotCommand(g.vmid)
	if err != nil {
		return plain(http.StatusBadRequest, "invalid_vmid")
	}
	if err := c.Can("vm.console", g.resource()); err != nil {
		return err
	}
	conn, err := g.open(c, true)
	if err != nil {
		return err
	}
	// Someone who may not use the console where the guest runs now gets the
	// answer of a failure, which does not tell where that is.
	failed := noPicture{Reason: "ssh_failed"}
	mayWatchOn := func(node string) (bool, error) {
		there := g
		there.node = node
		return allowedOr(c.Can("vm.console", there.resource()))
	}

	if last, ok := s.last(g); ok {
		if last.node != g.node {
			if may, err := mayWatchOn(last.node); err != nil {
				return err
			} else if !may {
				return c.JSON(http.StatusOK, failed)
			}
		}
		return send(c, last.jpeg, "X-Screenshot-Cache", "hit")
	}
	if !s.hasDisplay(c, conn, g) {
		return plain(http.StatusOK, "no_display")
	}

	take := func(node string) (nodessh.Result, error) {
		at, err := c.SSHNodes.Endpoint(c.Context(), nodessh.Connection{ID: conn.ID, BaseURL: conn.BaseURL, BehindProxy: conn.BehindProxy}, node)
		if err != nil {
			return nodessh.Result{}, err
		}
		return c.SSH.Run(c.Context(), g.conn, at.Target, nodessh.Command{Op: nodessh.OpScreenshot, Line: command})
	}
	broken := func(err error) error {
		c.Log.Error("cannot take a picture of a screen", "connection", g.conn, "vmid", g.vmid, "error", err)
		return plain(http.StatusOK, "error")
	}
	node := g.node
	result, err := take(node)
	if err != nil {
		return broken(err)
	}
	if !result.Success {
		// The guest may have moved to another node.
		now, err := g.locate(c.Context(), c.Proxmox, conn)
		if err == nil && now != "" && now != node {
			if may, err := mayWatchOn(now); err != nil {
				return err
			} else if !may {
				return c.JSON(http.StatusOK, failed)
			}
			node, failed.MovedTo = now, now
			if result, err = take(node); err != nil {
				return broken(err)
			}
		}
	}
	if !result.Success || result.Output == "" {
		if result.Error != "" { // names the host, so it stays in the log
			c.Log.Error("cannot take a picture of a screen", "connection", g.conn, "vmid", g.vmid, "error", result.Error)
		}
		return c.JSON(http.StatusOK, failed)
	}
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(result.Output))
	encoded := encode(raw)
	if encoded == nil {
		failed.Reason = "decode_failed"
		return c.JSON(http.StatusOK, failed)
	}
	s.keep(g, picture{encoded, node, time.Now()})
	if node != g.node {
		return send(c, encoded, "X-Screenshot-Moved-To", node)
	}
	return send(c, encoded, "", "")
}

// Picture takes a JPEG picture of the screen of a virtual machine. It is nil
// when the nodes of the connection cannot be reached over SSH. The caller has
// checked who may see it.
func Picture(ctx context.Context, k *api.Kit, conn proxmox.Connection, node, vmid string) ([]byte, error) {
	command, err := nodessh.ScreenshotCommand(vmid)
	if err != nil || k.SSH == nil || k.SSHNodes == nil {
		return nil, err
	}
	if has, err := sshReady(ctx, k, conn.ID); err != nil || !has {
		return nil, err
	}
	at, err := k.SSHNodes.Endpoint(ctx, nodessh.Connection{ID: conn.ID, BaseURL: conn.BaseURL, BehindProxy: conn.BehindProxy}, node)
	if err != nil {
		return nil, err
	}
	result, err := k.SSH.Run(ctx, conn.ID, at.Target, nodessh.Command{Op: nodessh.OpScreenshot, Line: command})
	if err != nil {
		return nil, err
	}
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(result.Output))
	picture := encode(raw)
	if picture == nil {
		return nil, fmt.Errorf("the node sent no picture: %s", result.Error)
	}
	return picture, nil
}

// allowedOr tells a refusal from a check that failed.
func allowedOr(err error) (bool, error) {
	var refused *api.Refusal
	var token *apitoken.Refusal
	if errors.As(err, &refused) || errors.As(err, &token) && token.Status == http.StatusForbidden {
		return false, nil
	}
	return err == nil, err
}

func send(c *api.Call, jpeg []byte, header, value string) error {
	h := c.W.Header()
	h.Set("Content-Type", "image/jpeg")
	h.Set("Cache-Control", "no-store")
	if header != "" {
		h.Set(header, value)
	}
	c.W.WriteHeader(http.StatusOK)
	_, _ = c.W.Write(jpeg)
	return nil
}

func (s *screens) last(g guest) (picture, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pictures[g]
	return p, ok && time.Since(p.at) < pictureFor
}

func (s *screens) keep(g guest, p picture) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pictures == nil {
		s.pictures = map[guest]picture{}
	}
	for old, last := range s.pictures {
		if time.Since(last.at) >= pictureFor {
			delete(s.pictures, old)
		}
	}
	s.pictures[g] = p
	g.node = p.node
	s.pictures[g] = p
}

// hasDisplay reports whether the guest has a screen to take a picture of. One
// with only a serial console has none.
func (s *screens) hasDisplay(c *api.Call, conn proxmox.Connection, g guest) bool {
	s.mu.Lock()
	d, ok := s.displays[g]
	s.mu.Unlock()
	if ok && time.Since(d.at) < displayFor {
		return d.exists
	}
	config, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/config"))
	if err != nil {
		return true // the picture may still work
	}
	vga := strings.TrimSpace(strings.ToLower(loose.Text(config["vga"])))
	d = display{!strings.HasPrefix(vga, "serial") && vga != "none", time.Now()}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.displays == nil {
		s.displays = map[guest]display{}
	}
	for old, last := range s.displays {
		if time.Since(last.at) >= displayFor {
			delete(s.displays, old)
		}
	}
	s.displays[g] = d
	return d.exists
}

// encode turns a binary PPM picture, which QEMU writes, into a JPEG one. It
// returns nil when the picture is not complete.
func encode(ppm []byte) []byte {
	at := 0
	word := func() string {
		for at < len(ppm) {
			if ppm[at] == '#' { // a comment, to the end of the line
				for at < len(ppm) && ppm[at] != '\n' {
					at++
				}
			} else if !blank(ppm[at]) {
				break
			} else {
				at++
			}
		}
		start := at
		for at < len(ppm) && !blank(ppm[at]) && ppm[at] != '#' {
			at++
		}
		return string(ppm[start:at])
	}
	if word() != "P6" {
		return nil
	}
	var size [3]int // width, height and the highest value of a colour
	for i := range size {
		n, err := strconv.Atoi(word())
		if err != nil || n <= 0 || n > 65535 {
			return nil
		}
		size[i] = n
	}
	width, height, bytesPerColour := size[0], size[1], 1
	if size[2] > 255 {
		bytesPerColour = 2 // the high byte comes first and is enough
	}
	at++ // one blank ends the header
	if at+width*height*3*bytesPerColour > len(ppm) {
		return nil
	}
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for i := range width * height {
		from := at + i*3*bytesPerColour
		img.Pix[i*4], img.Pix[i*4+1], img.Pix[i*4+2], img.Pix[i*4+3] = ppm[from], ppm[from+bytesPerColour], ppm[from+2*bytesPerColour], 255
	}
	var out bytes.Buffer
	if jpeg.Encode(&out, img, &jpeg.Options{Quality: 75}) != nil {
		return nil // larger than the format allows
	}
	return out.Bytes()
}

func blank(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' }
