package databases

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// change is one thing that a tenant changes on a database.
type change struct {
	Allowed   *allowed `json:"allowed"`
	Size      *string  `json:"size"`
	StorageGB *int     `json:"storageGb"`
	Instances *int     `json:"instances"`
	Image     *string  `json:"image"` // the version that the database shows as newer
}

// work returns the name of the work that a change is, or "" when it is none or two.
func (w *change) work() (name string) {
	for work, there := range map[string]bool{"allowed": w.Allowed != nil, "size": w.Size != nil, "storage": w.StorageGB != nil, "instances": w.Instances != nil, "image": w.Image != nil} {
		if there && name != "" {
			return ""
		}
		if there {
			name = work
		}
	}
	return name
}

// tried returns a database as a change would leave it, or why the change cannot be.
func (w *change) tried(c *api.Call, d *database) (*database, error) {
	if w.work() == "" {
		return nil, wrong("", "Change one thing at a time: allowed, size, storageGb, instances or image")
	}
	if w.Allowed != nil {
		if err := w.Allowed.check(); err != nil {
			return nil, err
		}
	}
	if err := d.usable(); err != nil {
		return nil, err
	}
	p, err := find(c.Context(), c.DB, d.Platform, "")
	if err != nil {
		return nil, err
	}
	next := *d
	return &next, w.apply(p, &next)
}

// apply writes a change into the row of a database. A size or a number of instances that
// found no room is given up with it, so that nobody waits for a node to take away access.
// What the database has needs no offer, so one can always go back to it.
func (w *change) apply(p *platform, d *database) (err error) {
	d.Size, d.Instances = d.has()
	defer func() { d.HasRoom = d.Size == d.Fitted && d.Instances == d.FittedInstances }()
	switch {
	case w.Allowed != nil:
		d.Leaving = allowed{Addresses: without(append(d.Leaving.Addresses, d.Allowed.Addresses...), w.Allowed.Addresses), Networks: without(append(d.Leaving.Networks, d.Allowed.Networks...), w.Allowed.Networks),
			Shared: (d.Leaving.Shared || d.Allowed.Shared) && !w.Allowed.Shared}
		d.Allowed = *w.Allowed
	case w.Size != nil:
		if d.Size.Name != *w.Size { // one keeps the figures it was made with
			d.Size, err = p.size(*w.Size)
		}
	case w.StorageGB != nil:
		if *w.StorageGB < d.StorageGB {
			return wrong("storageGb", "Storage grows, and never gets smaller. Restore a backup into a new database instead")
		}
		if *w.StorageGB > mostStorage {
			return wrong("storageGb", "A database has 5 to 16384 GiB of storage")
		}
		d.StorageGB = *w.StorageGB
	case w.Instances != nil:
		if d.Instances != *w.Instances {
			err = p.counts(*w.Instances)
		}
		d.Instances = *w.Instances
	case w.Image != nil:
		if there := newer(d.Image); there == "" || there != *w.Image {
			return wrong("image", "There is no such newer version")
		}
		d.Image = images[major(d.Image)]
	}
	return err
}

// without returns what is in all and not in some, each once.
func without(all, some []string) []string {
	out := slices.DeleteFunc(slices.Clone(all), func(s string) bool { return slices.Contains(some, s) })
	slices.Sort(out)
	return slices.Compact(append([]string{}, out...))
}

func (a allowed) empty() bool { return len(a.Addresses)+len(a.Networks) == 0 && !a.Shared }

func (d *database) equals(o *database) bool {
	return d.needs() == o.needs() && d.Size == o.Size && d.Image == o.Image && d.Allowed.Shared == o.Allowed.Shared && slices.Equal(d.Allowed.Addresses, o.Allowed.Addresses) && slices.Equal(d.Allowed.Networks, o.Allowed.Networks)
}

func changeDatabase(c *api.Call, v vdc.Place) (*database, error) {
	var w change
	if err := read(c, &w); err != nil {
		return nil, err
	}
	ctx := c.Context()
	d, err := inVDC(v.ID).one(ctx, c.DB, c.Param("database"), "")
	if err != nil {
		return nil, err
	}
	now, err := w.tried(c, d)
	if err != nil {
		return nil, err
	}
	last, err := workOf(ctx, c.Kit, d, false)
	if err != nil {
		return nil, err
	}
	choice := allowed{}
	if w.Allowed != nil {
		choice = *w.Allowed
	}
	// The same once more is no work, unless it stopped on the way there.
	if now.equals(d) && d.Leaving.empty() && (last == nil || last.Status == k8sruns.Done) {
		_, err := showDatabase(c, http.StatusOK, inVDC(v.ID), d.ID)
		return nil, err
	}
	if err := choice.alone(c, func() error {
		return begin(c, d, w.work(), func(tx pgx.Tx) error {
			p, err := offered(ctx, tx, d.Platform, v)
			if err != nil {
				return err
			}
			d, err := inVDC(v.ID).one(ctx, tx, d.ID, " FOR UPDATE")
			if err != nil {
				return err
			}
			if err := d.usable(); err != nil {
				return err
			}
			was := d.needs()
			if err := w.apply(p, d); err != nil {
				return err
			}
			if w.Allowed != nil {
				from, err := d.Allowed.ranges(ctx, tx, p, d)
				if err != nil {
					return err
				}
				d.Ranges = texts(inOrder(append(readRanges(d.Ranges), from...)))
			}
			if err := reserve(ctx, tx, p.ID, v.ID, was, d.needs()); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE databases SET size = $2, vcpus = $3, memory_mb = $4, storage_gb = $5, instances = $6, image = $7, allowed_addresses = $8, allowed_networks = $9, allowed_shared = $10, leaving_addresses = $11, leaving_networks = $12, leaving_shared = $13, ranges = $14, has_room = $15
				WHERE id = $1`,
				d.ID, d.Size.Name, d.Size.VCPUs, d.Size.MemoryMB, d.StorageGB, d.Instances, d.Image, d.Allowed.Addresses, d.Allowed.Networks, d.Allowed.Shared, d.Leaving.Addresses, d.Leaving.Networks, d.Leaving.Shared, d.Ranges, d.HasRoom)
			return err
		})
	}); err != nil {
		return nil, err
	}
	return showDatabase(c, http.StatusAccepted, inVDC(v.ID), d.ID)
}

// filters waits until the Service lets in who is on the list. The policy was written
// before, and the network of the cluster takes it over within moments. Only then may
// somebody else get a network or an address that left the list.
func (j *job) filters() error {
	own, from, err := j.lets()
	if err != nil {
		return err
	}
	if err := j.until(untilAddress, "the Service still has another list", func() (bool, error) {
		o, err := j.client.Get(j.Context(), k8s.Path(core, j.d.Namespace, "services", j.d.Object+"-lb"))
		return slices.Equal(k8s.Strings(o, "spec", "loadBalancerSourceRanges"), filter(from)), err
	}); err != nil {
		return j.because("The new list does not hold yet", err)
	}
	_, err = j.DB.Exec(j.Through(), `UPDATE databases SET leaving_addresses = '{}', leaving_networks = '{}', leaving_shared = false, ranges = $2 WHERE id = $1`, j.d.ID, texts(own))
	return err
}

// claims returns the claims that belong to the Cluster of this database, by its uid. The
// label alone could be on one of somebody else.
func (j *job) claims() ([]any, error) {
	all, err := j.client.All(j.Context(), k8s.Path(core, j.d.Namespace, "persistentvolumeclaims"), url.Values{"labelSelector": {member + "=" + j.d.Object}})
	return slices.DeleteFunc(all.Items, func(o any) bool {
		return !slices.ContainsFunc(k8s.Items(o, "metadata", "ownerReferences"), func(by any) bool {
			return k8s.Text(by, "kind") == "Cluster" && k8s.Text(by, "name") == j.d.Object && k8s.Text(by, "uid") == j.d.UID
		})
	}), err
}

// gib reads an amount of storage.
func gib(o any, path ...string) float64 {
	n, _ := k8s.Quantity(k8s.String(o, path...))
	return n / (1 << 30)
}

// disks waits until every disk has grown. PostgreSQL stops when its disk is full, and the
// operator then grows nothing by itself. So here the claims grow directly.
func (j *job) disks() error {
	want := float64(j.d.StorageGB)
	if err := j.until(untilServing, "not every disk has grown", func() (bool, error) {
		o, err := j.object()
		if err != nil {
			return false, err
		}
		claims, err := j.claims()
		if err != nil {
			return false, err
		}
		grown := len(claims) >= j.d.Instances
		for _, one := range claims {
			grown = grown && gib(one, "status", "capacity", "storage") >= want
			if k8s.Text(o, "status", "phase") != diskFull || gib(one, "spec", "resources", "requests", "storage") >= want {
				continue
			}
			j.Say("The disk is full, so its claim %s grows directly.", k8s.Name(one))
			_, err := j.client.Send(j.Through(), http.MethodPatch, k8s.Path(core, j.d.Namespace, "persistentvolumeclaims", k8s.Name(one)), k8s.Object{
				"metadata": k8s.Object{"uid": uidOf(one), "resourceVersion": k8s.Text(one, "metadata", "resourceVersion")},
				"spec":     k8s.Object{"resources": k8s.Object{"requests": k8s.Object{"storage": strconv.Itoa(j.d.StorageGB) + "Gi"}}}}, k8s.MergePatch)
			if err != nil && k8s.Code(err) != k8s.Conflict { // somebody changed it meanwhile: look again
				return false, err
			}
		}
		if !grown {
			return false, nil
		}
		return j.serves(o)
	}); err != nil {
		return j.because("The disks did not grow yet", err)
	}
	return nil
}
