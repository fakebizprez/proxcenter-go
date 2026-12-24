package branding

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

var typeOf = map[string]string{"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "svg": "image/svg+xml", "webp": "image/webp", "ico": "image/x-icon", "gif": "image/gif"}

// takeIn stores the pictures that older versions kept on the disk of one
// server, so that every server has them, and makes the logos for emails that
// are missing. Nothing that is stored already changes, so it runs at every
// start. Ported from lib/branding/importDiskAssets.ts and emailLogo.ts.
func takeIn(ctx context.Context, k *api.Kit) {
	taken, err := fromDisk(ctx, k)
	if err != nil && ctx.Err() == nil {
		k.Log.Error("cannot store the pictures on disk", "error", err)
	}
	made, err := emailLogos(ctx, k)
	if err != nil && ctx.Err() == nil {
		k.Log.Error("cannot make the logos for emails", "error", err)
	}
	if taken > 0 || made > 0 {
		k.Log.Info("stored pictures of an older version", "pictures", taken, "email logos", made)
	}
}

// fromDisk stores the files of data/uploads. A link that leaves that folder is
// not followed.
func fromDisk(ctx context.Context, k *api.Kit) (taken int, err error) {
	data := k.Getenv("PROXCENTER_DATA_DIR")
	if data == "" {
		data = "data"
	}
	root, err := os.OpenRoot(data)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer root.Close()
	files := root.FS()
	take := func(tenant, kind, file string) error {
		name := path.Base(file)
		ext := strings.ToLower(name[strings.LastIndexByte(name, '.')+1:])
		info, err := root.Stat(file)
		if typeOf[ext] == "" || err != nil || !info.Mode().IsRegular() || info.Size() > maxBackground {
			return nil
		}
		if a, err := loadAsset(ctx, k.DB, tenant, kind, slotOf(name)); err != nil || a != nil {
			return err
		}
		content, err := root.ReadFile(file)
		if err != nil {
			return err
		}
		// Another server or an upload may be first.
		tag, err := k.DB.Exec(ctx, `INSERT INTO uploaded_assets (tenant_id, kind, slot, ext, content_type, data, updated_at) VALUES ($1, $2, $3, $4, $5, $6, now() AT TIME ZONE 'UTC') ON CONFLICT DO NOTHING`,
			tenant, kind, slotOf(name), ext, typeOf[ext], content)
		if err == nil {
			taken += int(tag.RowsAffected())
		}
		return err
	}
	var failed []error
	for _, kind := range []string{"branding", "login-bg"} {
		dir := path.Join("uploads", kind)
		entries, err := fs.ReadDir(files, dir)
		if err != nil {
			continue // most installs have none
		}
		for _, e := range entries {
			if !e.IsDir() { // from before there were tenants
				failed = append(failed, take("default", kind, path.Join(dir, e.Name())))
				continue
			}
			own, err := fs.ReadDir(files, path.Join(dir, e.Name()))
			failed = append(failed, err)
			for _, f := range own {
				failed = append(failed, take(e.Name(), kind, path.Join(dir, e.Name(), f.Name())))
			}
		}
	}
	return taken, errors.Join(failed...)
}

// emailLogos makes the copy for emails of each logo that has none.
func emailLogos(ctx context.Context, k *api.Kit) (made int, err error) {
	rows, err := k.DB.Query(ctx, `SELECT tenant_id FROM uploaded_assets l WHERE kind = 'branding' AND slot = 'logo'
		AND NOT EXISTS (SELECT FROM uploaded_assets e WHERE e.tenant_id = l.tenant_id AND e.kind = 'branding' AND e.slot = $1)`, emailSlot)
	if err != nil {
		return 0, err
	}
	missing, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	for _, tenant := range slices.Sorted(slices.Values(missing)) {
		logo, err := loadAsset(ctx, k.DB, tenant, "branding", "logo")
		if err != nil {
			return made, fmt.Errorf("read the logo of %s: %w", tenant, err)
		}
		if logo == nil {
			continue
		}
		small := emailLogo(logo.Data)
		if small == nil {
			continue
		}
		if err := storeAsset(ctx, k.DB, tenant, "branding", emailSlot, asset{"png", "image/png", small}); err != nil {
			return made, err
		}
		made++
	}
	return made, nil
}
