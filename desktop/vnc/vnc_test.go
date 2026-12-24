package vnc

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	colors "image/color"
	"image/png"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
)

// server plays the other end: it checks the greeting and leaves the rest to
// play.
func server(t *testing.T, w, h int, play func(net.Conn)) *Conn {
	t.Helper()
	here, there := net.Pipe()
	t.Cleanup(func() { _ = here.Close(); _ = there.Close() })
	go func() {
		say := func(b ...byte) { _, _ = there.Write(b) }
		hear := func(n int) []byte { b := make([]byte, n); _, _ = io.ReadFull(there, b); return b }
		say([]byte("RFB 003.008\n")...)
		if v := string(hear(12)); v != "RFB 003.008\n" {
			t.Errorf("greeted with %q", v)
		}
		say(2, 1, 2)
		if k := hear(1); k[0] != 2 {
			t.Errorf("chose %d", k[0])
		}
		say(bytes.Repeat([]byte{7}, 16)...)
		want, _ := respond(bytes.Repeat([]byte{7}, 16), "ticket")
		if got := hear(16); !bytes.Equal(got, want) {
			t.Error("a wrong proof of the password")
		}
		say(0, 0, 0, 0)
		hear(1)
		say(append([]byte{0, byte(w), 0, byte(h), 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 2}, "vm"...)...)
		hear(20 + 4 + 4*len(encodings))
		play(there)
	}()
	c, err := Connect(here, "ticket")
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "vm" {
		t.Errorf("the name is %q", c.Name)
	}
	return c
}

func rect(x, y, w, h int, kind int32, data ...byte) []byte {
	b := []byte{0, byte(x), 0, byte(y), 0, byte(w), 0, byte(h)}
	return append(binary.BigEndian.AppendUint32(b, uint32(kind)), data...)
}

func update(rects ...[]byte) []byte {
	return append([]byte{0, 0, 0, byte(len(rects))}, bytes.Join(rects, nil)...)
}

// drawn runs updates and returns the picture after them.
func drawn(t *testing.T, w, h int, updates ...[]byte) (*image.RGBA, error) {
	t.Helper()
	c := server(t, w, h, func(there net.Conn) {
		ask := make([]byte, 10)
		for _, u := range updates {
			if _, err := io.ReadFull(there, ask); err != nil {
				return
			}
			_, _ = there.Write(u)
		}
		_, _ = io.ReadFull(there, ask)
		_ = there.Close()
	})
	err := c.Run(func() {})
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return c.Copy(nil), err
}

// shown writes a picture as one letter for each pixel.
func shown(m *image.RGBA) string {
	var b strings.Builder
	for y := range m.Rect.Dy() {
		for x := range m.Rect.Dx() {
			p := m.RGBAAt(x, y)
			letter, ok := map[colors.RGBA]string{{255, 0, 0, 255}: "r", {0, 255, 0, 255}: "g", {0, 0, 255, 255}: "b", {0, 0, 0, 255}: "."}[p]
			if !ok {
				letter = fmt.Sprint(p)
			}
			b.WriteString(letter)
		}
		b.WriteByte('|')
	}
	return b.String()
}

var red, green, blue = []byte{255, 0, 0}, []byte{0, 255, 0}, []byte{0, 0, 255}

func cat(parts ...any) (out []byte) {
	for _, p := range parts {
		switch p := p.(type) {
		case []byte:
			out = append(out, p...)
		case int:
			out = append(out, byte(p))
		}
	}
	return out
}

// packer makes the one stream that all ZRLE rectangles share.
type packer struct {
	b bytes.Buffer
	z *zlib.Writer
}

func (p *packer) pack(data []byte) []byte {
	if p.z == nil {
		p.z = zlib.NewWriter(&p.b)
	}
	_, _ = p.z.Write(data)
	_ = p.z.Flush()
	out := binary.BigEndian.AppendUint32(nil, uint32(p.b.Len()))
	out = append(out, p.b.Bytes()...)
	p.b.Reset()
	return out
}

func TestPictures(t *testing.T) {
	pixel := func(c []byte) []byte { return cat(c, 0) }
	z := &packer{}
	zrle := func(x, y, w, h int, parts ...any) []byte { return rect(x, y, w, h, encZRLE, z.pack(cat(parts...))...) }
	for _, c := range []struct {
		name    string
		w, h    int
		updates [][]byte
		want    string
	}{
		{"raw", 3, 2, [][]byte{update(rect(1, 0, 2, 2, encRaw, cat(pixel(red), pixel(green), pixel(blue), pixel(red))...))}, ".rg|.br|"},
		{"copies, also over itself", 1, 4, [][]byte{update(rect(0, 0, 1, 3, encRaw, cat(pixel(red), pixel(green), pixel(blue))...)), update(rect(0, 1, 1, 3, encCopy, 0, 0, 0, 0))}, "r|r|g|b|"},
		{"copies upwards", 1, 4, [][]byte{update(rect(0, 1, 1, 3, encRaw, cat(pixel(red), pixel(green), pixel(blue))...)), update(rect(0, 0, 1, 3, encCopy, 0, 0, 0, 1))}, "r|g|b|b|"},
		{"hextile", 18, 1, [][]byte{update(rect(0, 0, 18, 1, encHextile, cat(2|4|8, pixel(red), pixel(green), 1, 0x20, 0x10, 8|16, 1, pixel(blue), 0x10, 0x00)...))}, "rrggrrrrrrrrrrrrrb|"},
		{"a new size", 1, 1, [][]byte{update(rect(0, 0, 2, 1, encResize)), update(rect(0, 0, 2, 1, encRaw, cat(pixel(red), pixel(blue))...))}, "rb|"},
		{"packed, in one stream", 4, 2, [][]byte{
			update(zrle(0, 0, 4, 2, 1, green)),
			update(zrle(0, 0, 2, 1, 0, red, blue), zrle(0, 1, 4, 1, 2, red, blue, 0b01010000)),
		}, "rbgg|rbrb|"},
		{"packed with 4 colors", 5, 1, [][]byte{update(func() []byte { z = &packer{}; return zrle(0, 0, 5, 1, 3, red, green, blue, 0b00011000, 0b01000000) }())}, "rgbrg|"},
		{"packed with 16 colors", 3, 1, [][]byte{update(func() []byte {
			z = &packer{}
			return zrle(0, 0, 3, 1, 5, red, green, blue, red, red, 0x01, 0x20)
		}())}, "rgb|"},
		{"packed in runs", 4, 1, [][]byte{update(func() []byte { z = &packer{}; return zrle(0, 0, 4, 1, 128, red, 2, blue, 0) }())}, "rrrb|"},
		{"packed in runs with a palette", 4, 1, [][]byte{update(func() []byte { z = &packer{}; return zrle(0, 0, 4, 1, 130, red, blue, 1, 128, 2) }())}, "brrr|"},
	} {
		m, err := drawn(t, c.w, c.h, c.updates...)
		if err != nil || shown(m) != c.want {
			t.Errorf("%s: %v\ngot  %s\nwant %s", c.name, err, shown(m), c.want)
		}
	}
	// A run longer than one byte can say, over a whole tile.
	z = &packer{}
	m, err := drawn(t, 64, 64, update(zrle(0, 0, 64, 64, 128, red, bytes.Repeat([]byte{255}, 16), 15)))
	if err != nil || strings.Trim(shown(m), "r|") != "" {
		t.Errorf("a long run: %v", err)
	}
}

func TestBadPictures(t *testing.T) {
	bad := func(parts ...any) []byte { return rect(0, 0, 4, 1, encZRLE, (&packer{}).pack(cat(parts...))...) }
	for name, u := range map[string][]byte{
		"outside":                    rect(3, 0, 2, 1, encRaw, make([]byte, 8)...),
		"copies from outside":        rect(0, 0, 2, 1, encCopy, 0, 3, 0, 0),
		"a part outside of its tile": rect(0, 0, 4, 1, encHextile, 8, 1, 0x30, 0x10),
		"an unknown kind":            rect(0, 0, 1, 1, 99),
		"no size":                    rect(0, 0, 0, 5, encResize),
		"a run too long":             bad(128, red, 9),
		"a color not in the palette": bad(3, red, green, blue, 0xff),
		"a run not in the palette":   bad(130, red, blue, 5),
		"an unknown tile":            bad(17),
		"too little":                 bad(0, red),
		"not packed":                 rect(0, 0, 4, 1, encZRLE, 0, 0, 0, 3, 1, 2, 3),
	} {
		if _, err := drawn(t, 4, 1, update(u)); err == nil {
			t.Errorf("%s was drawn", name)
		}
	}
}

func TestRefused(t *testing.T) {
	for name, c := range map[string]struct{ says, want string }{
		"another protocol": {"HTTP/1.1 400\n", "no VNC server"},
		"a reason":         {"RFB 003.008\n\x00\x00\x00\x00\x04busy", "busy"},
		"unknown ways":     {"RFB 003.008\n\x01\x13", "not known here"},
		"a wrong password": {"RFB 003.008\n\x01\x02" + strings.Repeat("a", 16) + "\x00\x00\x00\x01\x00\x00\x00\x02no", "refused the password: no"},
		"an old server":    {"RFB 003.003\n\x00\x00\x00\x02" + strings.Repeat("a", 16) + "\x00\x00\x00\x01", "refused the password"},
	} {
		here, there := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, there) }()
		go func() { _, _ = there.Write([]byte(c.says)) }()
		if _, err := Connect(here, "x"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		_ = here.Close()
	}
}

func FuzzScreen(f *testing.F) {
	f.Add(update(rect(0, 0, 4, 1, encZRLE, (&packer{}).pack(cat(130, red, blue, 1, 128, 2))...)))
	f.Add(update(rect(0, 0, 4, 1, encHextile, 8, 1, 0x30, 0x10)))
	f.Fuzz(func(t *testing.T, said []byte) {
		hello := "RFB 003.008\n\x01\x01\x00\x00\x00\x00\x00\x08\x00\x08" + strings.Repeat("\x00", 16) + "\x00\x00\x00\x00"
		c, err := Connect(&deaf{strings.NewReader(hello + string(said))}, "")
		if err != nil {
			t.Fatal(err)
		}
		if c.Run(func() {}) == nil {
			t.Error("it never ended")
		}
	})
}

type deaf struct{ io.Reader }

func (*deaf) Write(p []byte) (int, error) { return len(p), nil }
func (*deaf) Close() error                { return nil }

func TestKeys(t *testing.T) {
	var sent []string
	k := keyboard{send: func(k Key, down bool) { sent = append(sent, fmt.Sprintf("%x/%x %v", k.Symbol, k.Code, down)) }}
	expect := func(name string, want ...string) {
		t.Helper()
		if strings.Join(sent, ",") != strings.Join(want, ",") {
			t.Errorf("%s sent %q, want %q", name, sent, want)
		}
		sent = nil
	}
	a := ui.KeyEvent{Key: ui.KeyA, Code: ui.CodeKeyA, Mods: ui.Shift}
	k.press(a)
	expect("Shift+A", "ffe1/2a true", "41/1e true")
	k.release(ui.KeyEvent{Key: ui.KeyA, Code: ui.CodeKeyA})
	expect("letting go", "41/1e false", "ffe1/2a false")
	if k.press(ui.KeyEvent{Key: ui.KeyW, Code: ui.CodeKeyW, Mods: ui.Super}) {
		t.Error("Command+W went to the guest")
	}
	expect("Command+W")
	k.press(ui.KeyEvent{Key: ui.KeyDelete, Code: ui.CodeDelete, Mods: ui.Ctrl | ui.Alt})
	expect("Ctrl+Alt+Del", "ffe3/1d true", "ffe9/38 true", "ffff/d3 true")
	k.letGo()
	expect("losing the keyboard", "ffff/d3 false", "ffe3/1d false", "ffe9/38 false")
}

func TestPlace(t *testing.T) {
	for _, c := range []struct {
		x, y   float32
		px, py int
	}{{50, 0, 0, 0}, {149, 99, 99, 99}, {100, 50, 50, 50}, {0, 0, -50, 0}} {
		if x, y := place(c.x, c.y, [2]float32{200, 100}, 100, 100); x != c.px || y != c.py {
			t.Errorf("%v,%v is %d,%d", c.x, c.y, x, y)
		}
	}
}

func TestView(t *testing.T) {
	here, there := net.Pipe()
	got := make(chan string, 64)
	go func() {
		_, _ = there.Write([]byte("RFB 003.008\n\x01\x01"))
		_, _ = io.ReadFull(there, make([]byte, 13))
		_, _ = there.Write([]byte("\x00\x00\x00\x00"))
		_, _ = io.ReadFull(there, make([]byte, 1))
		_, _ = there.Write([]byte("\x00\x02\x00\x02" + strings.Repeat("\x00", 16) + "\x00\x00\x00\x02vm"))
		_, _ = io.ReadFull(there, make([]byte, 24+4*len(encodings)+10))
		_, _ = there.Write(update(rect(0, 0, 0, 0, encQEMUKeys), rect(0, 0, 2, 2, encRaw, bytes.Repeat([]byte{255, 0, 0, 0}, 4)...)))
		for {
			kind := make([]byte, 1)
			if _, err := io.ReadFull(there, kind); err != nil {
				return
			}
			n := map[byte]int{3: 9, 5: 5, 255: 11}[kind[0]]
			rest := make([]byte, n)
			_, _ = io.ReadFull(there, rest)
			if kind[0] != 3 {
				got <- hex.EncodeToString(append(kind, rest...))
			}
		}
	}()
	tt := ui.NewTester(func() {
		View(func(context.Context) (io.ReadWriteCloser, string, error) { return here, "", nil })
	}, 400, 300)
	defer tt.Close()
	red := func() bool { p := tt.Image().RGBAAt(200, 200); return p.R == 255 && p.G == 0 }
	for end := time.Now().Add(10 * time.Second); !tt.HasText("vm") || !red(); tt.Frame() {
		if time.Now().After(end) {
			t.Fatalf("no picture: %q", tt.Texts())
		}
		time.Sleep(5 * time.Millisecond)
	}
	want := func(name, hex string) {
		t.Helper()
		select {
		case g := <-got:
			if g != hex {
				t.Errorf("%s sent %s, want %s", name, g, hex)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("%s sent nothing", name)
		}
	}
	if err := tt.Click("Ctrl+Alt+Del"); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"ff0000010000ffe30000001d", "ff0000010000ffe900000038", "ff0000010000ffff000000d3", "ff0000000000ffff000000d3", "ff0000000000ffe900000038", "ff0000000000ffe30000001d"} {
		want("Ctrl+Alt+Del", m)
	}
	_ = there.Close()
	for end := time.Now().Add(10 * time.Second); !tt.HasText("Disconnected"); tt.Frame() {
		if time.Now().After(end) {
			t.Fatalf("the end does not show: %q", tt.Texts())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestRealServer looks at a running VNC server, such as QEMU, when
// VNC_TEST_ADDRESS and VNC_TEST_PASSWORD name one. It keeps the picture in
// VNC_TEST_PICTURE.
func TestRealServer(t *testing.T) {
	address := os.Getenv("VNC_TEST_ADDRESS")
	if address == "" {
		t.Skip("no VNC_TEST_ADDRESS")
	}
	for name, kinds := range map[string][]int32{"all": encodings, "hextile": {encHextile, encResize, encQEMUKeys}, "raw": {encRaw, encResize}} {
		before := encodings
		encodings = kinds
		raw, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		c, err := Connect(raw, os.Getenv("VNC_TEST_PASSWORD"))
		encodings = before
		if err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(3*time.Second, func() { _ = c.Key(Key{0xff1b, 1}, true); _ = c.Key(Key{0xff1b, 1}, false); _ = c.Pointer(5, 5, 0) })
		time.AfterFunc(5*time.Second, func() { _ = raw.Close() })
		n := 0
		err = c.Run(func() { n++ })
		w, h := c.Size()
		t.Logf("%s: %q, %d by %d, %d changes, by place %v, ended with %v", name, c.Name, w, h, n, c.qemuKeys, err)
		if !errors.Is(err, net.ErrClosed) || n == 0 {
			t.Errorf("%s: %d changes and %v", name, n, err)
		}
		if path := os.Getenv("VNC_TEST_PICTURE"); path != "" {
			f, err := os.Create(path + "-" + name + ".png")
			if err != nil {
				t.Fatal(err)
			}
			_ = png.Encode(f, c.Copy(nil))
			_ = f.Close()
		}
	}
}
