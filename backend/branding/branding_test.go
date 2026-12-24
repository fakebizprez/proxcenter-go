package branding

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/harness/vectors"
)

func TestNodeVectors(t *testing.T) {
	var cases []struct {
		Input  struct{ URL, Owner, Reader string }
		Output struct{ Scoped, Bare string }
	}
	vectors.Load(t, &cases)
	for _, c := range cases {
		if got := scoped(c.Input.URL, c.Input.Owner, c.Input.Reader); got != c.Output.Scoped {
			t.Errorf("%+v: %s, want %s", c.Input, got, c.Output.Scoped)
		}
		if got := bare(c.Input.URL); got != c.Output.Bare {
			t.Errorf("%s: %s, want %s", c.Input.URL, got, c.Output.Bare)
		}
	}
}

func sample(t *testing.T, width, height int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, width, height))
	for i := range width * height {
		img.Set(i%width, i/width, color.NRGBA{R: 200, A: 255})
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestEmailLogo(t *testing.T) {
	for _, tt := range [][4]int{{600, 100, 400, 67}, {100, 200, 40, 80}, {10, 10, 80, 80}, {2000, 1, 400, 1}} {
		size, format, err := image.DecodeConfig(bytes.NewReader(emailLogo(sample(t, tt[0], tt[1]))))
		if err != nil || format != "png" || size.Width != tt[2] || size.Height != tt[3] {
			t.Errorf("%v: %s of %dx%d, %v", tt, format, size.Width, size.Height, err)
		}
	}
	huge := sample(t, 1, 1)
	copy(huge[16:], []byte{0, 1, 0, 0, 0, 1, 0, 0}) // claims 65536 by 65536
	for name, data := range map[string][]byte{"drawing": []byte("<svg/>"), "nothing": nil, "cut short": sample(t, 50, 50)[:60], "huge": huge} {
		if emailLogo(data) != nil {
			t.Errorf("%s: a copy", name)
		}
	}
}

func TestReadForm(t *testing.T) {
	send := func(fill func(*multipart.Writer)) *http.Request {
		var b bytes.Buffer
		w := multipart.NewWriter(&b)
		fill(w)
		_ = w.Close()
		r := httptest.NewRequest("POST", "/", &b)
		r.Header.Set("Content-Type", w.FormDataContentType())
		return r
	}
	add := func(w *multipart.Writer, disposition, kind, data string) {
		part, _ := w.CreatePart(textproto.MIMEHeader{"Content-Disposition": {disposition}, "Content-Type": {kind}})
		_, _ = part.Write([]byte(data))
	}
	r := send(func(w *multipart.Writer) {
		add(w, `form-data; name="file"; filename="../A.b/C.PNG"`, "Image/PNG", "12345678")
		add(w, `form-data; name="file"; filename="second"`, "image/gif", "x")
		_ = w.WriteField("type", "logo")
		_ = w.WriteField("type", "other")
	})
	file, kind, err := readForm(r, 4)
	if err != nil || file == nil || kind != "logo" || file.Type != "image/png" || file.Name != "../A.b/C.PNG" || string(file.Data) != "12345" {
		t.Errorf("%+v, %q, %v", file, kind, err)
	}
	file, _, err = readForm(send(func(w *multipart.Writer) { _ = w.WriteField("file", "text") }), 4)
	if err != nil || file == nil || file.Type != "" {
		t.Errorf("text in place of a file: %+v, %v", file, err)
	}
	if file, _, err := readForm(send(func(w *multipart.Writer) { _ = w.WriteField("file", "") }), 4); err != nil || file != nil {
		t.Errorf("empty field: %+v, %v", file, err)
	}
	cut := send(func(w *multipart.Writer) { _ = w.WriteField("type", strings.Repeat("x", 500)) })
	cut.Body = http.MaxBytesReader(nil, cut.Body, 90)
	if _, _, err := readForm(cut, 4); err == nil {
		t.Error("a cut form was read")
	}
	if _, _, err := readForm(httptest.NewRequest("POST", "/", strings.NewReader("{}")), 4); err == nil {
		t.Error("something else was read as a form")
	}
}

func TestOnDisk(t *testing.T) {
	data := t.TempDir()
	write := func(name string) {
		full := filepath.Join(data, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("uploads/branding/acme/logo.png")
	write("uploads/branding/old.png")
	write("secret.png")
	if err := os.Symlink("/etc/hosts", filepath.Join(data, "uploads/branding/acme/link.png")); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		owner, name string
		want        bool
	}{
		{"acme", "logo.png", true}, {"other", "logo.png", false}, {"acme", "none.png", false}, {"acme", "link.png", false}, {"acme", "../old.png", false},
		{"..", "branding", false}, {"acme", "..", false}, {"../..", "secret.png", false}, {".", "old.png", false},
	} {
		if got := onDisk(data, "branding", tt.owner, tt.name); (got != nil) != tt.want {
			t.Errorf("%s of %s: %q", tt.name, tt.owner, got)
		}
	}
	if onDisk(filepath.Join(data, "none"), "branding", "acme", "logo.png") != nil {
		t.Error("read without a folder")
	}
}
