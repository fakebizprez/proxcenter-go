package vnc

import (
	"context"
	"errors"
	"image"
	"io"
	"sync/atomic"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// Open opens a connection to a screen, with its password. The connection ends
// with ctx.
type Open func(ctx context.Context) (io.ReadWriteCloser, string, error)

var (
	black = s.Of(s.Grow(1), s.Background(s.RGB(0, 0, 0)))
	bar   = s.Of(s.Padding(6, 10), s.Gap(8), s.Align(s.Center))
)

// notch is how far a wheel or touchpad scrolls for one step in the guest.
const notch = 40

// View shows a screen, with buttons for what a keyboard cannot send. It
// connects as it opens and ends with the view.
func View(open Open) {
	v := &viewer{open: open, c: ui.Current(), state: ui.NewSignal("Connecting…"), live: ui.NewSignal(false), picture: ui.NewBitmap(image.NewRGBA(image.Rect(0, 0, 1, 1)))}
	v.keys.send = func(k Key, down bool) { v.do(func(c *Conn) error { return c.Key(k, down) }) }
	ui.OnCleanup(func() { v.stop() })
	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Stretch)).Children(func() {
		ui.Row().Style(bar).Children(func() {
			ui.Text(v.state).Style(s.Grow(1), s.NoWrap(true), s.TextColor(s.Palette.TextMuted))
			ui.Button("Ctrl+Alt+Del").Disabled(func() bool { return !v.live.Get() }).OnClick(func() {
				all := []Key{Control, Alt, Delete}
				for _, k := range all {
					v.keys.send(k, true)
				}
				for i := range all {
					v.keys.send(all[len(all)-1-i], false)
				}
				v.box.Focus()
			})
			ui.Button("Connect again").Disabled(v.live).OnClick(func() { v.connect(); v.box.Focus() })
		})
		v.box = ui.Box().Style(black).Label("Screen").Focusable()
		v.box.Draw(func(p *ui.Painter, r ui.Rect) {
			v.size = [2]float32{r.W, r.H}
			p.Image(v.picture, r, ui.Contain)
		})
		v.box.OnPointer(v.pointer)
		v.box.OnPointerMove(func(x, y float32) { v.point(x, y, v.buttons) })
		v.box.OnScroll(v.scroll)
		v.box.OnKey(v.keys.press)
		v.box.OnKeyUp(v.keys.release)
		v.box.OnFocus(func(in bool) {
			if !in {
				v.keys.letGo()
			}
		})
		v.box.Focus()
	})
	v.connect()
}

type viewer struct {
	open  Open
	c     *ui.Context
	box   ui.Element
	state *ui.Signal[string]
	live  *ui.Signal[bool]

	picture *ui.Bitmap
	now     *image.RGBA // what picture shows
	spare   *image.RGBA // the one before, to copy the next one into
	size    [2]float32  // of the box
	buttons byte
	scrolls float32
	keys    keyboard

	todo chan func(*Conn) error // of the connection there is
	stop context.CancelFunc
}

// do sends something without waiting. What a dead connection does not take is
// lost.
func (v *viewer) do(f func(*Conn) error) {
	select {
	case v.todo <- f:
	default:
	}
}

func (v *viewer) connect() {
	if v.stop != nil {
		v.stop()
	}
	ctx, stop := context.WithCancel(context.Background())
	todo := make(chan func(*Conn) error, 1024)
	v.stop, v.todo, v.buttons = stop, todo, 0
	v.keys.held, v.keys.mods = nil, 0
	v.state.Set("Connecting…")
	go func() {
		err := v.follow(ctx, todo)
		v.c.Post(func() {
			if ctx.Err() != nil { // closed, or connected again
				return
			}
			stop()
			v.live.Set(false)
			v.state.Set("Disconnected")
			if err != nil && !errors.Is(err, io.EOF) {
				v.state.Set("Disconnected: " + err.Error())
			}
		})
	}()
}

func (v *viewer) follow(ctx context.Context, todo chan func(*Conn) error) error {
	raw, password, err := v.open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = raw.Close() }()
	defer context.AfterFunc(ctx, func() { _ = raw.Close() })()
	c, err := Connect(raw, password)
	if err != nil {
		return err
	}
	v.c.Post(func() {
		if ctx.Err() == nil {
			v.live.Set(true)
			v.state.Set(c.Name)
		}
	})
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			case f := <-todo:
				if f(c) != nil {
					_ = raw.Close()
					return
				}
			}
		}
	}()
	var waiting atomic.Bool // one picture at a time, however fast they come
	return c.Run(func() {
		if waiting.Swap(true) {
			return
		}
		v.c.Post(func() {
			waiting.Store(false)
			if ctx.Err() != nil {
				return
			}
			next := c.Copy(v.spare)
			v.picture.Update(next)
			v.now, v.spare = next, v.now
			v.box.Repaint()
		})
	})
}

// place turns a point of the box into one of the screen. The picture is in the
// middle and keeps its shape.
func place(x, y float32, box [2]float32, w, h int) (int, int) {
	scale := min(box[0]/float32(w), box[1]/float32(h))
	if scale <= 0 {
		return 0, 0
	}
	return int((x - (box[0]-scale*float32(w))/2) / scale), int((y - (box[1]-scale*float32(h))/2) / scale)
}

func (v *viewer) point(x, y float32, buttons byte) {
	w, h := v.picture.Size()
	px, py := place(x, y, v.size, w, h)
	v.do(func(c *Conn) error { return c.Pointer(px, py, buttons) })
}

func (v *viewer) pointer(e ui.PointerEvent) {
	button := map[int]byte{0: Left, 1: Right, 2: Middle}[e.Button]
	switch e.Kind {
	case ui.PointerPress:
		v.box.Focus()
		v.buttons |= button
	case ui.PointerRelease:
		v.buttons &^= button
	case ui.PointerCancel:
		v.buttons = 0
	}
	v.point(e.X, e.Y, v.buttons)
}

func (v *viewer) scroll(e ui.ScrollEvent) bool {
	for v.scrolls += e.DY; v.scrolls >= notch || v.scrolls <= -notch; {
		wheel := byte(WheelDown)
		if v.scrolls < 0 {
			wheel = WheelUp
			v.scrolls += notch
		} else {
			v.scrolls -= notch
		}
		v.point(e.X, e.Y, v.buttons|wheel)
		v.point(e.X, e.Y, v.buttons)
	}
	return true
}

// keyboard remembers what is held, because the window may never hear that a
// key was let go.
type keyboard struct {
	send func(Key, bool)
	held map[spot]Key
	mods ui.Modifiers
}

type spot struct {
	code ui.KeyCode
	key  ui.Key
}

var modifiers = []struct {
	is ui.Modifiers
	k  Key
}{{ui.Ctrl, Control}, {ui.Alt, Alt}, {ui.Shift, Shift}}

// hold presses and releases Control, Alt and Shift until they are as mods.
func (k *keyboard) hold(mods ui.Modifiers) {
	for _, m := range modifiers {
		if now := mods&m.is != 0; now != (k.mods&m.is != 0) {
			k.send(m.k, now)
		}
	}
	k.mods = mods
}

// press sends a key. Those with Command stay with the app.
func (k *keyboard) press(e ui.KeyEvent) bool {
	if e.Mods&ui.Super != 0 {
		return false
	}
	k.hold(e.Mods)
	if e.Code >= ui.CodeControlLeft && e.Code <= ui.CodeSuperRight {
		return true
	}
	key := keyOf(e)
	if key == (Key{}) {
		return false
	}
	if k.held == nil {
		k.held = map[spot]Key{}
	}
	k.held[spot{e.Code, e.Key}] = key
	k.send(key, true)
	return true
}

func (k *keyboard) release(e ui.KeyEvent) bool {
	at := spot{e.Code, e.Key}
	key, ok := k.held[at]
	if ok {
		delete(k.held, at)
		k.send(key, false)
	}
	k.hold(e.Mods &^ ui.Super)
	return ok
}

// letGo releases everything, as the window loses the keyboard.
func (k *keyboard) letGo() {
	for _, key := range k.held {
		k.send(key, false)
	}
	k.held = nil
	k.hold(0)
}
