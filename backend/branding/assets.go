package branding

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	_ "image/gif"  // formats a logo can have
	_ "image/jpeg" // same

	"github.com/jackc/pgx/v5"
	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp" // same

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

// asset is an uploaded picture. It is kept in the database, where every server
// of an installation finds it.
type asset struct {
	Ext, Type string
	Data      []byte
}

func loadAsset(ctx context.Context, db settings.Querier, tenant, kind, slot string) (*asset, error) {
	var a asset
	err := db.QueryRow(ctx, `SELECT ext, content_type, data FROM uploaded_assets WHERE tenant_id = $1 AND kind = $2 AND slot = $3`, tenant, kind, slot).Scan(&a.Ext, &a.Type, &a.Data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read an uploaded picture: %w", err)
	}
	return &a, nil
}

func storeAsset(ctx context.Context, db settings.Querier, tenant, kind, slot string, a asset) error {
	_, err := db.Exec(ctx, `INSERT INTO uploaded_assets (tenant_id, kind, slot, ext, content_type, data, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (tenant_id, kind, slot) DO UPDATE SET ext = excluded.ext, content_type = excluded.content_type, data = excluded.data, updated_at = excluded.updated_at`,
		tenant, kind, slot, a.Ext, a.Type, a.Data, time.Now().UTC().Truncate(time.Millisecond))
	return err
}

func removeAsset(ctx context.Context, db settings.Querier, tenant, kind, slot string) error {
	_, err := db.Exec(ctx, `DELETE FROM uploaded_assets WHERE tenant_id = $1 AND kind = $2 AND slot = $3`, tenant, kind, slot)
	return err
}

// upload is a sent file.
type upload struct {
	asset
	Name string
}

// readForm reads a form with one file. The file is nil when there is none, and
// at most one byte longer than limit. A text in its place has no type.
func readForm(r *http.Request, limit int64) (file *upload, kind string, err error) {
	form, err := r.MultipartReader()
	if err != nil {
		return nil, "", err
	}
	var hasFile, hasKind bool
	for {
		part, err := form.NextRawPart()
		if errors.Is(err, io.EOF) {
			return file, kind, nil
		}
		if err != nil {
			return nil, "", err
		}
		switch part.FormName() {
		case "file":
			if hasFile {
				continue
			}
			hasFile = true
			if file, err = readFile(part, limit); err != nil {
				return nil, "", err
			}
		case "type":
			if hasKind {
				continue
			}
			hasKind = true
			text, err := io.ReadAll(io.LimitReader(part, 100))
			if err != nil {
				return nil, "", err
			}
			kind = string(text)
		}
	}
}

func readFile(part *multipart.Part, limit int64) (*upload, error) {
	data, err := io.ReadAll(io.LimitReader(part, limit+1))
	if err != nil {
		return nil, err
	}
	_, fields, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
	if err != nil {
		return nil, err
	}
	name, isFile := fields["filename"]
	if !isFile {
		if len(data) == 0 {
			return nil, nil
		}
		return &upload{}, nil
	}
	return &upload{asset{Type: strings.ToLower(strings.TrimSpace(part.Header.Get("Content-Type"))), Data: data}, name}, nil
}

// The size of a logo in an email: twice what is shown, for sharp screens.
const emailWidth, emailHeight = 400, 80

// maxPixels keeps a small file from filling the memory with a huge picture.
const maxPixels = 50_000_000

// emailLogo returns a logo as a PNG that fits an email, because mail programs
// show few other formats. It is nil for what Go cannot draw, such as SVG.
func emailLogo(logo []byte) []byte {
	size, _, err := image.DecodeConfig(bytes.NewReader(logo))
	if err != nil || size.Width <= 0 || size.Height <= 0 || size.Width > maxPixels/size.Height {
		return nil
	}
	from, _, err := image.Decode(bytes.NewReader(logo))
	if err != nil {
		return nil
	}
	width, height := size.Width, size.Height
	scale := min(emailWidth/float64(width), emailHeight/float64(height))
	to := image.NewNRGBA(image.Rect(0, 0, max(1, int(float64(width)*scale+0.5)), max(1, int(float64(height)*scale+0.5))))
	draw.CatmullRom.Scale(to, to.Bounds(), from, from.Bounds(), draw.Src, nil)
	var out bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&out, to); err != nil {
		return nil
	}
	return out.Bytes()
}

// tenantOf is the tenant whose looks a request gets. The sign-in page has
// looks too, so nobody is refused: a visitor gets those of the provider.
func tenantOf(c *api.Call) string {
	if u, err := c.Sessions.User(c.R); err == nil {
		return u.Tenant
	}
	return "default"
}

// slotOf is the name of a file without its ending.
func slotOf(name string) string {
	if dot := strings.LastIndexByte(name, '.'); dot > 0 {
		return name[:dot]
	}
	return name
}

// serve answers with an uploaded picture. dir is its folder under data/uploads
// and types are what the endings there stand for.
func serve(kind, dir string, types map[string]string) func(*api.Call) error {
	return func(c *api.Call) error {
		h := c.W.Header()
		h.Set("Cache-Control", "private, max-age=3600")
		h.Set("Vary", "Cookie, Authorization")
		name := path.Base(c.Param("filename"))
		reader := tenantOf(c)
		owner := reader
		if kind == "branding" {
			_, source, err := settings.Get(c.Context(), c.DB, "branding", reader)
			if err != nil {
				return err
			}
			if source != "" {
				owner = source
			}
		}
		// Naming an owner shows an upload before it is saved. It gives no right
		// to the files of others.
		if asked := c.R.URL.Query().Get("tenant"); asked != "" {
			if asked != reader && asked != owner {
				return api.Refuse(http.StatusNotFound, "Not found")
			}
			owner = asked
		}
		owners := []string{owner}
		if kind == "branding" && owner != "default" {
			// A tenant that saved the looks it inherited keeps the address of a
			// file of the provider.
			owners = append(owners, "default")
		}
		slot := slotOf(name)
		for _, owner := range owners {
			a, err := loadAsset(c.Context(), c.DB, owner, kind, slot)
			if err != nil {
				return err
			}
			if a != nil {
				return picture(c, a.Type, a.Data)
			}
		}
		for _, owner := range owners {
			if data := onDisk(c.Getenv("PROXCENTER_DATA_DIR"), dir, owner, name); data != nil {
				kind := types[strings.ToLower(name[strings.LastIndexByte(name, '.')+1:])]
				if kind == "" {
					kind = "application/octet-stream"
				}
				return picture(c, kind, data)
			}
		}
		return api.Refuse(http.StatusNotFound, "Not found")
	}
}

// picture answers with a stored picture. A drawing can hold scripts, so it gets
// a policy that runs and loads nothing, also when its address is opened.
func picture(c *api.Call, kind string, data []byte) error {
	if kind != "image/png" && kind != "image/jpeg" && kind != "image/webp" && kind != "image/gif" {
		c.W.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	}
	c.W.Header().Set("Content-Type", kind)
	_, _ = c.W.Write(data) // the reader may have left
	return nil
}

// onDisk reads a picture from before they were kept in the database. Nothing
// outside the folder of the owner is read, whatever the names are.
func onDisk(data, dir, owner, name string) []byte {
	for _, part := range []string{owner, name} {
		if part == "." || part == ".." || strings.ContainsAny(part, `/\`) {
			return nil
		}
	}
	if data == "" {
		data = "data"
	}
	root, err := os.OpenRoot(data)
	if err != nil {
		return nil
	}
	defer root.Close()
	file := path.Join("uploads", dir, owner, name)
	if info, err := root.Stat(file); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	content, err := root.ReadFile(file)
	if err != nil {
		return nil
	}
	return content
}
