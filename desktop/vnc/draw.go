package vnc

import (
	"errors"
	"fmt"
	"image"
	"io"
)

var errOutside = errors.New("the screen drew outside of itself")

// update reads one change of the picture. whole asks for all of it again,
// because it has a new size.
func (c *Conn) update() (whole bool, err error) {
	if _, err := c.r.Discard(1); err != nil {
		return false, err
	}
	n, err := c.u16()
	if err != nil {
		return false, err
	}
	for range n {
		x, y, err := c.pair()
		if err != nil {
			return whole, err
		}
		w, h, err := c.pair()
		if err != nil {
			return whole, err
		}
		kind, err := c.u32()
		if err != nil {
			return whole, err
		}
		switch int32(kind) {
		case encResize:
			if err := c.resize(w, h); err != nil {
				return whole, err
			}
			whole = true
			continue
		case encQEMUKeys:
			c.send.Lock()
			c.qemuKeys = true
			c.send.Unlock()
			continue
		}
		box := image.Rect(x, y, x+w, y+h)
		if !box.In(c.pic.Rect) { // only this goroutine gives it a new size
			return whole, errOutside
		}
		if box.Empty() && int32(kind) != encZRLE {
			continue
		}
		switch int32(kind) {
		case encRaw:
			err = c.raw(box)
		case encCopy:
			err = c.move(box)
		case encHextile:
			err = c.hextile(box)
		case encZRLE:
			err = c.zrle(box)
		default:
			err = fmt.Errorf("the screen sent a picture of an unknown kind, %d", int32(kind))
		}
		if err != nil {
			return whole, err
		}
	}
	return whole, nil
}

// room returns a buffer of n bytes, good until the next call.
func (c *Conn) room(n int) []byte {
	if cap(c.buf) < n {
		c.buf = make([]byte, n)
	}
	return c.buf[:n]
}

// put draws pixels of size bytes each into a box.
func (c *Conn) put(box image.Rectangle, pixels []byte, size int) {
	c.look.Lock()
	defer c.look.Unlock()
	at := 0
	for y := box.Min.Y; y < box.Max.Y; y++ {
		row := c.pic.Pix[c.pic.PixOffset(box.Min.X, y):]
		for i := 0; i < 4*box.Dx(); i += 4 {
			row[i], row[i+1], row[i+2] = pixels[at], pixels[at+1], pixels[at+2]
			at += size
		}
	}
}

type color [3]byte

func (c *Conn) fill(box image.Rectangle, with color) {
	c.look.Lock()
	defer c.look.Unlock()
	for y := box.Min.Y; y < box.Max.Y; y++ {
		row := c.pic.Pix[c.pic.PixOffset(box.Min.X, y):]
		for i := 0; i < 4*box.Dx(); i += 4 {
			row[i], row[i+1], row[i+2] = with[0], with[1], with[2]
		}
	}
}

func (c *Conn) raw(box image.Rectangle) error {
	for y := box.Min.Y; y < box.Max.Y; y++ { // by row, as it comes
		b := c.room(4 * box.Dx())
		if _, err := io.ReadFull(c.r, b); err != nil {
			return err
		}
		c.put(image.Rect(box.Min.X, y, box.Max.X, y+1), b, 4)
	}
	return nil
}

func (c *Conn) move(box image.Rectangle) error {
	x, y, err := c.pair()
	if err != nil {
		return err
	}
	from := image.Rect(x, y, x+box.Dx(), y+box.Dy())
	if !from.In(c.pic.Rect) {
		return errOutside
	}
	c.look.Lock()
	defer c.look.Unlock()
	for i := range box.Dy() {
		if from.Min.Y < box.Min.Y { // from the bottom, or it copies itself
			i = box.Dy() - 1 - i
		}
		to, of := c.pic.PixOffset(box.Min.X, box.Min.Y+i), c.pic.PixOffset(from.Min.X, from.Min.Y+i)
		copy(c.pic.Pix[to:to+4*box.Dx()], c.pic.Pix[of:of+4*box.Dx()])
	}
	return nil
}

// tiles calls each for the tiles of a box, row by row.
func tiles(box image.Rectangle, side int, each func(image.Rectangle) error) error {
	for y := box.Min.Y; y < box.Max.Y; y += side {
		for x := box.Min.X; x < box.Max.X; x += side {
			if err := each(image.Rect(x, y, x+side, y+side).Intersect(box)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Conn) hextile(box image.Rectangle) error {
	var back, front color
	pixel := func(into *color) error {
		b := c.room(4)
		_, err := io.ReadFull(c.r, b)
		copy(into[:], b)
		return err
	}
	return tiles(box, 16, func(t image.Rectangle) error {
		how, err := c.r.ReadByte()
		if err != nil {
			return err
		}
		if how&1 != 0 {
			return c.raw(t)
		}
		if how&2 != 0 {
			if err := pixel(&back); err != nil {
				return err
			}
		}
		if how&4 != 0 {
			if err := pixel(&front); err != nil {
				return err
			}
		}
		c.fill(t, back)
		if how&8 == 0 {
			return nil
		}
		n, err := c.r.ReadByte()
		if err != nil {
			return err
		}
		for range n {
			with := front
			if how&16 != 0 {
				if err := pixel(&with); err != nil {
					return err
				}
			}
			b := c.room(2)
			if _, err := io.ReadFull(c.r, b); err != nil {
				return err
			}
			x, y := t.Min.X+int(b[0]>>4), t.Min.Y+int(b[0]&15)
			part := image.Rect(x, y, x+int(b[1]>>4)+1, y+int(b[1]&15)+1)
			if !part.In(t) {
				return errOutside
			}
			c.fill(part, with)
		}
		return nil
	})
}

// zrle draws tiles that are packed together: whole, in one color, with a
// palette, or as runs of a color.
func (c *Conn) zrle(box image.Rectangle) error {
	packed, err := c.unpack()
	if err != nil {
		return err
	}
	r := &small{r: packed}
	pixels := make([]byte, 0, 3*tile*tile)
	return tiles(box, tile, func(t image.Rectangle) error {
		area := t.Dx() * t.Dy()
		how := r.byte()
		if how == 0 {
			b := pixels[:3*area]
			r.full(b)
			if r.err == nil {
				c.put(t, b, 3)
			}
			return r.err
		}
		var palette [128]color
		size := int(how & 127)
		for i := range size {
			r.full(palette[i][:])
		}
		switch {
		case r.err != nil:
			return r.err
		case how == 1:
			c.fill(t, palette[0])
			return nil
		case how > 16 && how < 128 || how == 129:
			return fmt.Errorf("the screen sent a tile of an unknown kind, %d", how)
		}
		out := pixels[:0]
		if how <= 16 {
			bits := 4
			if size <= 2 {
				bits = 1
			} else if size <= 4 {
				bits = 2
			}
			for range t.Dy() {
				var b byte
				left := 0
				for range t.Dx() {
					if left == 0 {
						b, left = r.byte(), 8
					}
					left -= bits
					i := int(b>>left) & (1<<bits - 1)
					if i >= size {
						return errors.New("the screen named a color that is not in its palette")
					}
					out = append(out, palette[i][:]...)
				}
			}
		} else {
			for len(out) < 3*area && r.err == nil {
				var with color
				run := true
				if size == 0 {
					r.full(with[:])
				} else {
					i := r.byte()
					if run = i > 127; int(i&127) >= size {
						return errors.New("the screen named a color that is not in its palette")
					}
					with = palette[i&127]
				}
				length := 1
				for more := run; more && r.err == nil; {
					b := r.byte()
					length += int(b)
					more = b == 255
				}
				if len(out)+3*length > 3*area {
					return errOutside
				}
				for range length {
					out = append(out, with[:]...)
				}
			}
		}
		if r.err == nil {
			c.put(t, out, 3)
		}
		return r.err
	})
}

// small reads little at a time and keeps the first error.
type small struct {
	r   io.Reader
	one [1]byte
	err error
}

func (s *small) full(b []byte) {
	if s.err == nil {
		_, s.err = io.ReadFull(s.r, b)
	}
}

func (s *small) byte() byte {
	s.full(s.one[:])
	return s.one[0]
}
