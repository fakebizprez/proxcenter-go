package tenant

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// PVE is what this package asks a Proxmox VE cluster. An answer in a form that
// is not expected must be an error, never an empty one.
type PVE interface {
	// Guests lists every guest of a cluster: GET /cluster/resources?type=vm.
	Guests(ctx context.Context, connection string) ([]Guest, error)
	// StorageShared reads the configuration of a storage, GET
	// /storage/{storage}: its shared flag and its type.
	StorageShared(ctx context.Context, connection, storage string) (shared bool, storageType string, err error)
}

// sharedTypes are the storages every node reaches. Proxmox does not always set
// the flag for them.
var sharedTypes = []string{"rbd", "cephfs", "nfs", "cifs", "glusterfs", "iscsi", "iscsidirect", "zfs", "pbs"}

// SharedStorage reports whether every node of a cluster reaches a storage, from what
// StorageShared returns.
func SharedStorage(flag bool, storageType string) bool {
	return flag || slices.Contains(sharedTypes, storageType)
}

// Upload is the file a storage write is about. Empty when the caller cannot
// name it.
type Upload struct {
	Filename string
	Content  *string // the Proxmox content type, when known
}

// ReadOnlyLibrary refuses a write to a storage that is an ISO library.
func ReadOnlyLibrary(storage string) *Refusal {
	return refuse(http.StatusForbidden, fmt.Sprintf(`Storage "%s" is a read-only ISO library`, storage))
}

// CheckStorageWrite refuses a write the tenant may not make. An IaaS tenant
// writes to storages of its vDC that other tenants do not share, and its own
// files to an ISO library that accepts uploads. infra must cover all vDCs.
func (s *Store) CheckStorageWrite(ctx context.Context, pve PVE, infra Infra, tenantID, connection, storage string, up Upload) error {
	notAccessible := func(cause error) error {
		return &Refusal{Status: http.StatusForbidden, Message: "Storage not accessible", cause: cause}
	}
	if infra.Kind == Provider || infra.Kind == MSP && infra.Owned.Has(connection) {
		return nil
	}
	cluster := infra.VDC.On(connection)
	if infra.Kind != IaaS || !cluster.Storages.Has(storage) {
		return notAccessible(nil)
	}
	if !cluster.Writable.Has(storage) {
		return s.checkLibraryWrite(ctx, cluster, tenantID, storage, up)
	}
	shared, storageType, err := pve.StorageShared(ctx, connection, storage)
	if err != nil {
		return notAccessible(err)
	}
	if SharedStorage(shared, storageType) {
		return refuse(http.StatusForbidden, "Shared storages are not writable from a tenant")
	}
	return nil
}

func (s *Store) checkLibraryWrite(ctx context.Context, cluster *Cluster, tenantID, storage string, up Upload) error {
	name := base(up.Filename)
	if !cluster.UploadLibraries.Has(storage) || name == "" {
		return refuse(http.StatusForbidden, "This storage is a read-only ISO library")
	}
	// Nothing checks who owns files of another type.
	if up.Content != nil && *up.Content != "iso" {
		return refuse(http.StatusForbidden, "Only ISO images can be written to an ISO library")
	}
	mine, all, err := s.Slugs(ctx, tenantID)
	if err != nil {
		return err
	}
	owner, _ := FileOwner(name, all)
	if owner != "" && owner == mine {
		return nil
	}
	hint := fmt.Sprintf("files on this ISO library must be named custom-%s-<name> to be yours", mine)
	if owner != "" {
		hint = fmt.Sprintf(`"%s" falls in another tenant's namespace (custom-%s-), rename it`, name, owner)
	}
	return refuse(http.StatusForbidden, hint+"; the provider catalogue and other tenants' files cannot be changed")
}

// UploadName returns the name a file must have on a storage. On an ISO library
// that accepts uploads, a file of an IaaS tenant gets the prefix of the tenant,
// so it cannot pass for the provider's.
func (s *Store) UploadName(ctx context.Context, infra Infra, tenantID, connection, storage, filename string) (string, error) {
	name := base(filename)
	cluster := infra.VDC.On(connection)
	if name == "" || infra.Kind != IaaS || cluster.Writable.Has(storage) || !cluster.UploadLibraries.Has(storage) {
		return filename, nil
	}
	mine, all, err := s.Slugs(ctx, tenantID)
	if err != nil {
		return "", err
	}
	if owner, _ := FileOwner(name, all); owner != "" && owner == mine {
		return name, nil
	}
	return UploadPrefix(tenantID, mine) + name, nil
}

// Slugs returns the slug of a tenant and those of every tenant, for FileOwner.
func (s *Store) Slugs(ctx context.Context, tenantID string) (mine string, all []string, err error) {
	rows, err := s.db.Query(ctx, `SELECT id, slug FROM tenants WHERE slug <> ''`)
	if err != nil {
		return "", nil, fmt.Errorf("list the tenant slugs: %w", err)
	}
	var id, slug string
	_, err = pgx.ForEachRow(rows, []any{&id, &slug}, func() error {
		all = append(all, slug)
		if id == tenantID {
			mine = slug
		}
		return nil
	})
	if err != nil {
		return "", nil, fmt.Errorf("list the tenant slugs: %w", err)
	}
	if mine == "" {
		mine = slugFromID(tenantID)
		all = append(all, mine)
	}
	return mine, all, nil
}

// UploadPrefix starts the name of every file a tenant uploads.
func UploadPrefix(tenantID, slug string) string {
	if slug == "" {
		slug = slugFromID(tenantID)
	}
	return "custom-" + slug + "-"
}

func slugFromID(id string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r - 'A' + 'a'
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			return r
		}
		return -1
	}, id)
}

// FileOwner tells whose file this is on a storage tenants share, from its name,
// which is all Proxmox keeps. The longest matching slug wins. Without an owner
// the file is the provider's, or nobody's when uploaded is true: hide that one
// and never write it.
func FileOwner(filename string, slugs []string) (owner string, uploaded bool) {
	name := base(filename)
	if !strings.HasPrefix(name, "custom-") {
		return "", false
	}
	for _, slug := range slugs {
		if len(slug) > len(owner) && strings.HasPrefix(name, "custom-"+slug+"-") {
			owner = slug
		}
	}
	return owner, true
}

func base(path string) string { return path[strings.LastIndexByte(path, '/')+1:] }
