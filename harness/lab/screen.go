package lab

import (
	"bufio"
	"bytes"
	"context"
	"crypto/des"
	"encoding/binary"
	"io"
	"math/bits"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/coder/websocket"
)

// Ticket opens the screen of a guest. As at Proxmox, it is the password of VNC too,
// of which only the first eight letters count.
const Ticket = "PVEVNC:6BCD1234::c2VjcmV0"

// The size of a screen.
const screenWidth, screenHeight = 320, 200

// Typed returns the keys that somebody pressed on the screen of a guest, as X
// numbers them.
func (c *Cluster) Typed(vmid int) []uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]uint32{}, c.typed[vmid]...)
}

// screen plays the VNC server of a guest over a WebSocket: colored stripes, and
// one more square for each key that is pressed.
func (c *Cluster) screen(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("vncticket") != Ticket || r.URL.Query().Get("port") != "5900" {
		http.Error(w, "permission denied - invalid PVEVNC ticket", http.StatusUnauthorized)
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	vmid, _ := strconv.Atoi(parts[len(parts)-2])
	socket, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true, Subprotocols: []string{"binary"}})
	if err != nil {
		return
	}
	defer func() { _ = socket.CloseNow() }()
	conn := websocket.NetConn(context.WithoutCancel(r.Context()), socket, websocket.MessageBinary)
	_ = c.play(conn, vmid) // the browser left
}

// play speaks RFB 3.8, RFC 6143.
func (c *Cluster) play(conn net.Conn, vmid int) error {
	in := bufio.NewReader(conn)
	hear := func(n int) ([]byte, error) { b := make([]byte, n); _, err := io.ReadFull(in, b); return b, err }
	say := func(b ...byte) error { _, err := conn.Write(b); return err }

	if err := say([]byte("RFB 003.008\n")...); err != nil {
		return err
	}
	if _, err := hear(12); err != nil {
		return err
	}
	if err := say(1, 2); err != nil { // one way: a password
		return err
	}
	challenge := random(16)
	if _, err := hear(1); err != nil {
		return err
	}
	if err := say(challenge...); err != nil {
		return err
	}
	if answer, err := hear(16); err != nil {
		return err
	} else if !bytes.Equal(answer, proof(challenge, Ticket)) {
		return say(append([]byte{0, 0, 0, 1, 0, 0, 0, 14}, "wrong password"...)...)
	}
	if err := say(0, 0, 0, 0); err != nil {
		return err
	}
	if _, err := hear(1); err != nil {
		return err
	}
	name := "guest " + strconv.Itoa(vmid)
	hello := binary.BigEndian.AppendUint16(nil, screenWidth)
	hello = binary.BigEndian.AppendUint16(hello, screenHeight)
	hello = append(hello, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0)
	hello = binary.BigEndian.AppendUint32(hello, uint32(len(name)))
	if err := say(append(hello, name...)...); err != nil {
		return err
	}

	shift := [3]byte{16, 8, 0} // where red, green and blue are
	shown := -1
	for {
		kind, err := in.ReadByte()
		if err != nil {
			return err
		}
		switch kind {
		case 0: // the form of the pixels
			b, err := hear(19)
			if err != nil {
				return err
			}
			copy(shift[:], b[3+10:])
		case 2: // the encodings, of which plain pixels are always one
			b, err := hear(3)
			if err != nil {
				return err
			}
			if _, err := hear(4 * int(binary.BigEndian.Uint16(b[1:]))); err != nil {
				return err
			}
		case 3: // a picture, please
			b, err := hear(9)
			if err != nil {
				return err
			}
			if pressed := len(c.Typed(vmid)); b[0] == 0 || pressed != shown {
				shown = pressed
				if err := say(picture(shift, pressed)...); err != nil {
					return err
				}
			}
		case 4: // a key
			b, err := hear(7)
			if err != nil {
				return err
			}
			if b[0] == 1 {
				c.mu.Lock()
				if c.typed == nil {
					c.typed = map[int][]uint32{}
				}
				c.typed[vmid] = append(c.typed[vmid], binary.BigEndian.Uint32(b[3:]))
				pressed := len(c.typed[vmid])
				c.mu.Unlock()
				shown = pressed
				if err := say(picture(shift, pressed)...); err != nil {
					return err
				}
			}
		case 5: // the mouse
			if _, err := hear(5); err != nil {
				return err
			}
		case 6: // the clipboard
			b, err := hear(7)
			if err != nil {
				return err
			}
			if _, err := hear(int(binary.BigEndian.Uint32(b[3:]))); err != nil {
				return err
			}
		default:
			return nil
		}
	}
}

// proof is the answer to a challenge. VNC reads the bits of the key backwards.
func proof(challenge []byte, password string) []byte {
	key := make([]byte, 8)
	copy(key, password)
	for i, b := range key {
		key[i] = bits.Reverse8(b)
	}
	block, _ := des.NewCipher(key) // the key has eight bytes
	out := make([]byte, 16)
	block.Encrypt(out, challenge)
	block.Encrypt(out[8:], challenge[8:])
	return out
}

func picture(shift [3]byte, pressed int) []byte {
	out := []byte{0, 0, 0, 1, 0, 0, 0, 0}
	out = binary.BigEndian.AppendUint16(out, screenWidth)
	out = binary.BigEndian.AppendUint16(out, screenHeight)
	out = binary.BigEndian.AppendUint32(out, 0) // plain pixels
	stripes := [][3]uint32{{20, 60, 90}, {30, 90, 120}, {50, 120, 110}, {200, 120, 40}}
	for y := range screenHeight {
		for x := range screenWidth {
			color := stripes[y*len(stripes)/screenHeight]
			if y > 8 && y < 20 && x%12 < 8 && x/12 < pressed {
				color = [3]uint32{255, 255, 255}
			}
			var pixel uint32
			for i, part := range color {
				pixel |= part << shift[i]
			}
			out = binary.LittleEndian.AppendUint32(out, pixel)
		}
	}
	return out
}
