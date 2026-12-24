# The MyGo prototype

`desktop/prototype` tests whether MyGo v1.0.0-beta.15 can carry the desktop app. It can. Measured on December 24, 2026 on macOS 27.2 (Apple silicon, 60 Hz), while other builds kept the machine busy:

| Part | Processor, share of one core | Memory held by Go |
| --- | --- | --- |
| 5,000 guests, nothing changes | 0.1 % | 46 MB |
| 5,000 guests, all change each second, with a chart | 0.8 % | 70 MB |
| 5,000 guests, scrolling 60 times a second | 9 % | 75 MB |
| 1080p screen, 30 new pictures a second, drawn natively | 10 % | 223 MB |
| The same, with a JPEG decoded for each picture | 46 % | 230 MB |
| Terminal fed by a stream, with a flood of lines | 24 % | 62 MB |

- The first window was asked for 140 to 170 ms after the start. The program is 14 MB.
- The screen showed all 30 pictures a second. Each was painted 3 to 15 ms after it came.
- A key took 25 ms on average from the event to the display, with MyGo's own tool `internal/inputlatency` (one run, 80 keys). About 2 ms of that is the app. The rest is the graphics card and the display.
- A web view gets the session through `mygo.Cookies.Set`, also as an `HttpOnly` cookie, so old pages can share the sign-in.

Not tested: noVNC in a web view, because the native screen is fast enough, a real VNC or SPICE stream, and signed updates.

## What to remember

- A table follows its top row when the order changes. A table that sorts live needs `Rows.KeepOffset(true)`.
- The app ends when its last window closes. Open the next window first.
- The terminal library is downloaded on the first use with `go run`. `mygo build` puts it into the app.
- Go's JPEG decoder is most of the cost of a console with video. Decode only the parts that changed.
- Test views with `ui.NewTester`, which opens no window. `internal/inputlatency` opens many: use `-mode type -runs 1`.
