// Prototype proves that MyGo can carry the desktop app: a table of 5,000
// guests that changes all the time, charts, a remote terminal, the screen of a
// machine at 1080p, and web pages that share the sign-in.
//
//	go run ./desktop/prototype            # look at it
//	go run ./desktop/prototype -measure   # print what each part costs, then quit
package main

import (
	"bytes"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"io"
	"log"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/plugins/terminal"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/chart"
)

type guest struct {
	ID           int
	Name, Node   string
	CPU, Memory  float64
	Running, Bad bool
}

func someGuests(n int) []guest {
	out := make([]guest, n)
	for i := range out {
		out[i] = guest{ID: 100 + i, Name: fmt.Sprintf("machine-%04d", i), Node: fmt.Sprintf("pve%d", i%16), CPU: rand.Float64(), Memory: rand.Float64(), Running: i%5 != 0}
	}
	return out
}

var (
	fill   = s.Of(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Stretch))
	single = s.Of(s.NoWrap(true))
	bar    = s.Of(s.Padding(8), s.Gap(8), s.Align(s.Center))
	graph  = s.Of(s.Height(160), s.Padding(8))
)

var columns = []ui.TableColumn{
	{Title: "ID", Width: 70, Sortable: true, Align: s.End}, {Title: "Name", MinWidth: 160, Sortable: true}, {Title: "Node", Width: 90, Sortable: true},
	{Title: "State", Width: 90}, {Title: "CPU", Width: 80, Sortable: true, Align: s.End}, {Title: "Memory", Width: 90, Sortable: true, Align: s.End},
}

func ordered(all []guest, by ui.SortOrder) []guest {
	out := slices.Clone(all)
	slices.SortStableFunc(out, func(a, b guest) int {
		d := a.ID - b.ID
		switch by.Column {
		case "Name":
			d = strings.Compare(a.Name, b.Name)
		case "Node":
			d = strings.Compare(a.Node, b.Node)
		case "CPU":
			d = int(1e6 * (a.CPU - b.CPU))
		case "Memory":
			d = int(1e6 * (a.Memory - b.Memory))
		}
		if by.Descending {
			return -d
		}
		return d
	})
	return out
}

// inventory is the table with a chart above it. Every second all rows change.
type inventory struct {
	guests *ui.Signal[[]guest]
	load   *ui.Signal[[]float32]
	order  *ui.Signal[ui.SortOrder]
	rows   func(by float32)
}

func newInventory(n int) *inventory {
	return &inventory{guests: ui.NewSignalFunc(someGuests(n), nil), load: ui.NewSignalFunc(make([]float32, 120), nil), order: ui.NewSignal(ui.SortOrder{Column: "CPU", Descending: true})}
}

func (v *inventory) change() {
	next := slices.Clone(v.guests.Peek())
	for i := range next {
		next[i].CPU = math.Min(1, math.Max(0, next[i].CPU+rand.Float64()*0.1-0.05))
	}
	v.guests.Set(next)
	v.load.Set(append(slices.Clone(v.load.Peek()[1:]), 0.5+0.4*rand.Float32()))
}

func (v *inventory) view() {
	shown := ui.NewMemoFunc(func() []guest { return ordered(v.guests.Get(), v.order.Get()) }, nil)
	ui.Column().Style(fill).Children(func() {
		area := ui.Box().Style(graph).Label("Load")
		area.Draw(func(p *ui.Painter, r ui.Rect) {
			ys := v.load.Peek()
			xs := make([]float32, len(ys))
			for i := range xs {
				xs[i] = float32(i) / float32(len(xs)-1)
			}
			p.StrokePath(chart.Line(r, xs, ys, chart.CurveMonotone), 2, s.Palette.Accent)
		})
		ui.Effect(func() { v.load.Get(); area.Repaint() })
		table := ui.Table(shown, func(g guest) int { return g.ID }, columns, func(g guest, col int) {
			ui.Text([]string{fmt.Sprint(g.ID), g.Name, g.Node, map[bool]string{true: "running", false: "stopped"}[g.Running], fmt.Sprintf("%.1f %%", 100*g.CPU), fmt.Sprintf("%.1f %%", 100*g.Memory)}[col]).Style(single)
		}).Sort(v.order).RowLabel(func(g guest) string { return g.Name }).Label("Guests")
		// Otherwise the table follows its top row to wherever that is sorted.
		table.Rows.KeepOffset(true)
		table.Style(s.Grow(1))
		v.rows = func(by float32) { table.Rows.ScrollBy(by) }
	})
}

// screen is what a machine shows, 1920 by 1080. Each picture is new, as when it
// plays a video.
type screen struct {
	bitmap *ui.Bitmap
	drawn  atomic.Int64
	late   atomic.Int64 // from having a picture to painting it, in all
	made   atomic.Int64
}

const wide, high = 1920, 1080

func newScreen() *screen {
	return &screen{bitmap: ui.NewBitmap(image.NewRGBA(image.Rect(0, 0, wide, high)))}
}

func (v *screen) view() {
	ui.Column().Style(fill).Children(func() {
		box := ui.Box().Style(s.Grow(1)).Label("Screen").Focusable()
		box.Draw(func(p *ui.Painter, r ui.Rect) {
			p.Image(v.bitmap, r, ui.Contain)
			if at := v.made.Swap(0); at != 0 {
				v.drawn.Add(1)
				v.late.Add(time.Now().UnixNano() - at)
			}
		})
		c := ui.Current()
		pictures := make(chan *image.RGBA, 1)
		stop := make(chan struct{})
		ui.OnCleanup(func() { close(stop) })
		go play(pictures, stop)
		go func() {
			for {
				select {
				case <-stop:
					return
				case m := <-pictures:
					v.made.Store(time.Now().UnixNano())
					c.Post(func() { v.bitmap.Update(m); box.Repaint() })
				}
			}
		}()
	})
}

var asJPEG = flag.Bool("jpeg", false, "decode a JPEG for each picture of the screen, as a console with Tight encoding does")

// play makes 30 pictures a second.
func play(to chan<- *image.RGBA, stop <-chan struct{}) {
	var frames []*image.RGBA
	var packed [][]byte
	for i := range 8 {
		m := image.NewRGBA(image.Rect(0, 0, wide, high))
		for y := range high {
			for x := range wide {
				m.SetRGBA(x, y, color.RGBA{uint8(x + 32*i), uint8(y + 16*i), uint8(x ^ y), 255})
			}
		}
		frames = append(frames, m)
		var b bytes.Buffer
		_ = jpeg.Encode(&b, m, &jpeg.Options{Quality: 80})
		packed = append(packed, b.Bytes())
	}
	tick := time.NewTicker(time.Second / 30)
	defer tick.Stop()
	for i := 0; ; i++ {
		select {
		case <-stop:
			return
		case <-tick.C:
		}
		next := image.NewRGBA(image.Rect(0, 0, wide, high))
		if *asJPEG {
			m, err := jpeg.Decode(bytes.NewReader(packed[i%len(packed)]))
			if err != nil {
				log.Fatal(err)
			}
			draw.Draw(next, next.Rect, m, image.Point{}, draw.Src)
		} else {
			copy(next.Pix, frames[i%len(frames)].Pix)
		}
		select {
		case to <- next:
		default: // the window is behind: skip it
		}
	}
}

// remote stands for a shell that comes over the network. It prints as fast as
// the terminal takes it, up to 4 MB a second.
type remote struct {
	*io.PipeReader
	typed atomic.Int64
	sizes atomic.Int64
}

func (r *remote) Write(p []byte) (int, error) { r.typed.Add(int64(len(p))); return len(p), nil }
func (r *remote) Resize(cols, rows int) error { r.sizes.Add(1); return nil }

func newRemote() *remote {
	pr, pw := io.Pipe()
	go func() {
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(pw, "\x1b[3%dm%08d\x1b[0m a line of a log that a busy machine writes, with some length to it\r\n", 1+i%6, i); err != nil {
				return
			}
			if i%500 == 499 {
				time.Sleep(10 * time.Millisecond)
			}
		}
	}()
	return &remote{PipeReader: pr}
}

// site is a page that needs the session cookie.
func site() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := "nobody"
		if c, err := r.Cookie("session"); err == nil {
			who = c.Value
		}
		fmt.Fprintf(w, "<!doctype html><title>signed in as %s</title><h1>Signed in as %s</h1>", who, who)
	}))
}

// spent is the processor time of this process so far.
func spent() time.Duration {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		log.Fatal(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

func measured(name string, d time.Duration, during func()) {
	time.Sleep(1500 * time.Millisecond) // to settle
	before, start := spent(), time.Now()
	if during != nil {
		during()
	}
	time.Sleep(d - time.Since(start))
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	fmt.Printf("%-34s %5.1f %% of a core, %4d MB held by Go\n", name, 100*float64(spent()-before)/float64(time.Since(start)), (m.Sys-m.HeapReleased)>>20)
}

func main() {
	measure := flag.Bool("measure", false, "print what each part costs, then quit")
	flag.Parse()
	started := time.Now()
	pages := site()
	mygo.App.WhenReady(func() {
		open := func(title string, view func()) *mygo.Window {
			return mygo.NewWindow(mygo.WindowOptions{Title: title, Width: 1100, Height: 700, Content: ui.View(view)})
		}
		list, monitor := newInventory(5000), newScreen()
		table := open("Guests", list.view)
		if !*measure {
			go every(time.Second, func() { table.Update(list.change) })
			open("Screen", monitor.view)
			showTerminal(open)
			showPage(open, pages.URL)
			return
		}
		go func() {
			fmt.Printf("%-34s %5d ms\n", "first window asked for after", time.Since(started).Milliseconds())
			const d = 6 * time.Second
			measured("table, nothing changes", d, nil)
			measured("table, all rows change each second", d, func() {
				for range 5 {
					table.Update(list.change)
					time.Sleep(time.Second)
				}
			})
			measured("table, scrolling 60 times a second", d, func() {
				for range 300 {
					table.Update(func() { list.rows(40) })
					time.Sleep(time.Second / 60)
				}
			})
			w := open("Screen", monitor.view)
			table.Close() // after the next one is open, or the app ends
			time.Sleep(time.Second)
			n, late := monitor.drawn.Load(), monitor.late.Load()
			start := time.Now()
			measured("screen, 1080p at 30 pictures", d, nil)
			n, late = monitor.drawn.Load()-n, monitor.late.Load()-late
			fmt.Printf("%-34s %5.1f a second, painted %.1f ms after they came\n", "", float64(n)/time.Since(start).Seconds(), float64(late)/float64(max(1, n))/1e6)
			last := w
			w, r := showTerminal(open)
			last.Close()
			measured("terminal, a flood of lines", d, nil)
			fmt.Printf("%-34s told its size %d times\n", "", r.sizes.Load())
			last = w
			w, web := showPage(open, pages.URL)
			last.Close()
			time.Sleep(2 * time.Second)
			said, err := web.Page().Eval(`document.body.innerText`)
			fmt.Printf("%-34s %q %v\n", "web view with the cookie", said, err)
			mygo.App.Quit()
		}()
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}

func every(d time.Duration, do func()) {
	for range time.Tick(d) {
		do()
	}
}

func showTerminal(open func(string, func()) *mygo.Window) (*mygo.Window, *remote) {
	r := newRemote()
	term, err := terminal.New(terminal.Options{Conn: r})
	if err != nil {
		log.Fatal(err)
	}
	w := open("Terminal", func() { terminal.View(term).Style(s.Width(s.Fill), s.Height(s.Fill)).Focus() })
	w.OnClosed(func() { go term.Close() })
	return w, r
}

func showPage(open func(string, func()) *mygo.Window, address string) (*mygo.Window, *mygo.WebView) {
	u, err := url.Parse(address)
	if err != nil {
		log.Fatal(err)
	}
	if err := mygo.Cookies.Set(mygo.Cookie{Name: "session", Value: "ada", Domain: u.Hostname(), HTTPOnly: true, SameSite: mygo.CookieSameSiteStrict}); err != nil {
		log.Fatal(err)
	}
	page := ui.NewSignal[*mygo.WebView](nil)
	w := open("Page", func() {
		ui.Column().Style(fill).Children(func() {
			ui.Row().Style(bar).Children(func() { ui.Text("A page of the old interface") })
			ui.Dynamic(func() {
				if v := page.Get(); v != nil {
					ui.WebView(v).Style(s.Grow(1))
				}
			})
		})
	})
	v, err := w.NewWebView(mygo.WebViewOptions{URL: address})
	if err != nil {
		log.Fatal(err)
	}
	w.Update(func() { page.Set(v) })
	return w, v
}
