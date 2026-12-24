// Package vnc shows the screen of a guest. It speaks the protocol of VNC
// (RFC 6143) with QEMU's keys, over a connection someone else has opened.
package vnc

import (
	"bufio"
	"compress/zlib"
	"crypto/des"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"io"
	"sync"
)

const (
	maxSide = 16384
	maxText = 64 << 10 // of a reason or a name
	tile    = 64       // of ZRLE

	encRaw      = 0
	encCopy     = 1
	encHextile  = 5
	encZRLE     = 16
	encResize   = -223
	encQEMUKeys = -258
)

// encodings are what we take, the best first.
var encodings = []int32{encZRLE, encCopy, encHextile, encRaw, encResize, encQEMUKeys}

// ErrPassword says that the server did not take the password.
var ErrPassword = errors.New("the screen refused the password")

// Conn is a connection to a screen.
type Conn struct {
	Name string

	conn io.ReadWriteCloser
	r    *bufio.Reader

	send     sync.Mutex
	qemuKeys bool // the server takes keys by their place, under send

	look sync.Mutex
	pic  *image.RGBA

	packed *feed // what the ZRLE rectangles have sent
	inflat io.Reader
	buf    []byte
}

// Connect signs in to a screen. Close the connection to end it.
func Connect(conn io.ReadWriteCloser, password string) (*Conn, error) {
	c := &Conn{conn: conn, r: bufio.NewReaderSize(conn, 64<<10), packed: &feed{}}
	if err := c.greet(password); err != nil {
		return nil, fmt.Errorf("open the screen: %w", err)
	}
	return c, nil
}

func (c *Conn) greet(password string) error {
	hello := make([]byte, 12)
	if _, err := io.ReadFull(c.r, hello); err != nil {
		return err
	}
	var major, minor int
	if n, _ := fmt.Sscanf(string(hello), "RFB %03d.%03d\n", &major, &minor); n != 2 || major < 3 {
		return errors.New("this is no VNC server")
	}
	switch { // the versions there are
	case major > 3 || minor >= 8:
		minor = 8
	case minor != 7:
		minor = 3
	}
	if err := c.write([]byte(fmt.Sprintf("RFB 003.%03d\n", minor))); err != nil {
		return err
	}
	kind, err := c.security(minor)
	if err != nil {
		return err
	}
	if kind == 2 {
		if err := c.prove(password); err != nil {
			return err
		}
	}
	if kind == 2 || minor == 8 {
		result, err := c.u32()
		if err != nil {
			return err
		}
		if result != 0 {
			if minor == 8 {
				if why, err := c.text(); err == nil && why != "" {
					return fmt.Errorf("%w: %s", ErrPassword, why)
				}
			}
			return ErrPassword
		}
	}
	if err := c.write([]byte{1}); err != nil { // others may watch too
		return err
	}
	w, h, err := c.pair()
	if err != nil {
		return err
	}
	if _, err := c.r.Discard(16); err != nil { // its pixels: we ask for our own
		return err
	}
	if c.Name, err = c.text(); err != nil {
		return err
	}
	if err := c.resize(w, h); err != nil {
		return err
	}
	// 32 bits a pixel, little endian: red, green, blue and one unused byte, as
	// image.RGBA has them.
	setup := []byte{0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0}
	setup = append(setup, 2, 0)
	setup = binary.BigEndian.AppendUint16(setup, uint16(len(encodings)))
	for _, e := range encodings {
		setup = binary.BigEndian.AppendUint32(setup, uint32(e))
	}
	return c.write(setup)
}

// security chooses how to sign in: 1 is without a password and 2 with one.
func (c *Conn) security(minor int) (byte, error) {
	var kinds []byte
	if minor == 3 {
		kind, err := c.u32()
		if err != nil {
			return 0, err
		}
		if kind != 0 {
			kinds = []byte{byte(min(kind, 255))}
		}
	} else {
		n, err := c.r.ReadByte()
		if err != nil {
			return 0, err
		}
		kinds = make([]byte, n)
		if _, err := io.ReadFull(c.r, kinds); err != nil {
			return 0, err
		}
	}
	if len(kinds) == 0 {
		why, err := c.text()
		if err != nil {
			return 0, err
		}
		return 0, errors.New(why)
	}
	for _, want := range []byte{2, 1} {
		for _, k := range kinds {
			if k != want {
				continue
			}
			if minor == 3 {
				return k, nil
			}
			return k, c.write([]byte{k})
		}
	}
	return 0, fmt.Errorf("the screen wants a way to sign in that is not known here: %v", kinds)
}

// prove answers the challenge of the server. The protocol fixes DES and its 8
// characters: the ticket is good only once and for a short time.
func (c *Conn) prove(password string) error {
	challenge := make([]byte, 16)
	if _, err := io.ReadFull(c.r, challenge); err != nil {
		return err
	}
	answer, err := respond(challenge, password)
	if err != nil {
		return err
	}
	return c.write(answer)
}

func respond(challenge []byte, password string) ([]byte, error) {
	key := make([]byte, 8)
	copy(key, password)
	for i, b := range key { // VNC reads the bits of the key backwards
		var back byte
		for range 8 {
			back, b = back<<1|b&1, b>>1
		}
		key[i] = back
	}
	block, err := des.NewCipher(key)
	if err != nil {
		return nil, err
	}
	answer := make([]byte, 16)
	block.Encrypt(answer[:8], challenge[:8])
	block.Encrypt(answer[8:], challenge[8:16])
	return answer, nil
}

// Run follows the screen until the connection ends. changed is called after
// each change, from the goroutine of Run.
func (c *Conn) Run(changed func()) error {
	if err := c.ask(false); err != nil {
		return err
	}
	for {
		kind, err := c.r.ReadByte()
		if err != nil {
			return err
		}
		switch kind {
		case 0:
			whole, err := c.update()
			if err != nil {
				return err
			}
			changed()
			if err := c.ask(!whole); err != nil {
				return err
			}
		case 1: // colors of a palette, which we do not use
			if _, err := c.r.Discard(3); err != nil {
				return err
			}
			n, err := c.u16()
			if err != nil {
				return err
			}
			if _, err := c.r.Discard(6 * n); err != nil {
				return err
			}
		case 2: // the bell
		case 3: // the clipboard of the guest, which stays there
			if _, err := c.r.Discard(3); err != nil {
				return err
			}
			n, err := c.u32()
			if err != nil {
				return err
			}
			if _, err := io.CopyN(io.Discard, c.r, int64(n)); err != nil {
				return err
			}
		default:
			return fmt.Errorf("the screen sent a message of an unknown kind, %d", kind)
		}
	}
}

// Copy copies the picture into to if that has its size, or into a new one.
func (c *Conn) Copy(to *image.RGBA) *image.RGBA {
	c.look.Lock()
	defer c.look.Unlock()
	if to == nil || to.Rect != c.pic.Rect {
		to = image.NewRGBA(c.pic.Rect)
	}
	copy(to.Pix, c.pic.Pix)
	return to
}

// Size returns the size of the screen.
func (c *Conn) Size() (w, h int) {
	c.look.Lock()
	defer c.look.Unlock()
	return c.pic.Rect.Dx(), c.pic.Rect.Dy()
}

// ask wants the next picture: what changes, or all of it.
func (c *Conn) ask(changes bool) error {
	w, h := c.Size()
	m := []byte{3, 0, 0, 0, 0, 0}
	if changes {
		m[1] = 1
	}
	m = binary.BigEndian.AppendUint16(m, uint16(w))
	return c.write(binary.BigEndian.AppendUint16(m, uint16(h)))
}

// Buttons of the pointer, for Pointer.
const (
	Left = 1 << iota
	Middle
	Right
	WheelUp
	WheelDown
)

// Pointer tells where the pointer is and which buttons are down.
func (c *Conn) Pointer(x, y int, buttons byte) error {
	w, h := c.Size()
	x, y = max(0, min(x, w-1)), max(0, min(y, h-1))
	return c.write([]byte{5, buttons, byte(x >> 8), byte(x), byte(y >> 8), byte(y)})
}

// Key presses or releases a key. A server that takes keys by their place gets
// the code, and so types with the layout of the guest. Others get the symbol.
func (c *Conn) Key(k Key, down bool) error {
	c.send.Lock()
	byPlace := c.qemuKeys && k.Code != 0
	c.send.Unlock()
	pressed := byte(0)
	if down {
		pressed = 1
	}
	if byPlace {
		m := []byte{255, 0, 0, pressed}
		m = binary.BigEndian.AppendUint32(m, k.Symbol)
		return c.write(binary.BigEndian.AppendUint32(m, k.Code))
	}
	if k.Symbol == 0 {
		return nil
	}
	return c.write(binary.BigEndian.AppendUint32([]byte{4, pressed, 0, 0}, k.Symbol))
}

// Close ends the connection.
func (c *Conn) Close() error { return c.conn.Close() }

func (c *Conn) write(b []byte) error {
	c.send.Lock()
	defer c.send.Unlock()
	_, err := c.conn.Write(b)
	return err
}

func (c *Conn) u16() (int, error) {
	var b [2]byte
	_, err := io.ReadFull(c.r, b[:])
	return int(binary.BigEndian.Uint16(b[:])), err
}

func (c *Conn) u32() (uint32, error) {
	var b [4]byte
	_, err := io.ReadFull(c.r, b[:])
	return binary.BigEndian.Uint32(b[:]), err
}

func (c *Conn) pair() (a, b int, err error) {
	if a, err = c.u16(); err == nil {
		b, err = c.u16()
	}
	return a, b, err
}

func (c *Conn) text() (string, error) {
	n, err := c.u32()
	if err != nil {
		return "", err
	}
	if n > maxText {
		return "", errors.New("the screen sent a text that is too long")
	}
	b := make([]byte, n)
	_, err = io.ReadFull(c.r, b)
	return string(b), err
}

// resize gives the picture a new size and clears it.
func (c *Conn) resize(w, h int) error {
	if w < 1 || h < 1 || w > maxSide || h > maxSide || w*h > maxSide*maxSide/4 {
		return fmt.Errorf("the screen has a size of %d by %d", w, h)
	}
	c.look.Lock()
	defer c.look.Unlock()
	c.pic = image.NewRGBA(image.Rect(0, 0, w, h))
	for i := 3; i < len(c.pic.Pix); i += 4 {
		c.pic.Pix[i] = 255
	}
	return nil
}

// feed gives the inflater exactly what came, and no more.
type feed struct{ b []byte }

func (f *feed) Read(p []byte) (int, error) {
	if len(f.b) == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	n := copy(p, f.b)
	f.b = f.b[n:]
	return n, nil
}

func (f *feed) ReadByte() (byte, error) {
	if len(f.b) == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	b := f.b[0]
	f.b = f.b[1:]
	return b, nil
}

// unpack adds what a rectangle has sent to the one stream there is.
func (c *Conn) unpack() (io.Reader, error) {
	n, err := c.u32()
	if err != nil {
		return nil, err
	}
	if n > 4*maxSide*maxSide/4 {
		return nil, errors.New("the screen sent a rectangle that is too large")
	}
	// It is read bit by bit, so that a false length takes no memory.
	rest := len(c.packed.b)
	c.packed.b = append(make([]byte, 0, rest+int(min(n, 1<<20))), c.packed.b...)
	for left := int(n); left > 0; {
		part := min(left, 1<<20)
		at := len(c.packed.b)
		c.packed.b = append(c.packed.b, make([]byte, part)...)
		if _, err := io.ReadFull(c.r, c.packed.b[at:]); err != nil {
			return nil, err
		}
		left -= part
	}
	if c.inflat == nil {
		z, err := zlib.NewReader(c.packed)
		if err != nil {
			return nil, err
		}
		c.inflat = z
	}
	return c.inflat, nil
}
