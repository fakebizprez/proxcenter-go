package databases

import (
	"cmp"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

var (
	errNotReady = refuse(http.StatusConflict, "NOT_READY", "This database is not ready for that", nil)
	errAway     = refuse(http.StatusServiceUnavailable, "UNREACHABLE", "The databases cannot be reached at the moment. Try again later", nil)
	errGone     = refuse(http.StatusConflict, "LOST", errLost.text, nil)
	// errOurs is a rule and no wall: whoever manages the cluster can read every Secret, and
	// whoever gives rights can make somebody who may see this.
	errOurs = refuse(http.StatusForbidden, "TENANT_ONLY", "Only the tenant of the database may do this", nil)
)

// reach returns the way to the cluster of a database, for a request.
func (d *database) reach(c *api.Call) (*k8s.Client, error) {
	cl, err := k8s.Find(c.Context(), c.Kit, authz.DefaultTenant, d.Cluster)
	if err != nil {
		return nil, away(c, d, err)
	}
	client, err := cl.Client()
	if err != nil {
		return nil, away(c, d, err)
	}
	return client, nil
}

// away is what a tenant hears of an error of the cluster. The log has its words.
func away(c *api.Call, d *database, err error) error {
	var cluster *k8s.Error
	if errors.As(err, &cluster) {
		c.Log.Warn("the cluster of a database refused", "database", d.ID, "status", cluster.Status, "message", cluster.Message)
	} else {
		c.Log.Warn("cannot reach the cluster of a database", "database", d.ID, "error", err)
	}
	return errAway
}

// usable refuses for a database that was never ready, or that goes.
func (d *database) usable() error {
	if d.Ready == nil || d.Deleted != nil || d.Kept != nil {
		return errNotReady
	}
	return nil
}

// idle refuses while something works on a database.
func (d *database) idle(c *api.Call) error {
	run, err := k8sruns.Of(c.Kit).Busy(c.Context(), lockOf(d.ID))
	if err == nil && run != "" {
		err = errBusy
	}
	return err
}

// ofTenant refuses the provider. A super admin can switch to every tenant, and stays one of
// the provider there. So does a token that such a user made.
func ofTenant(c *api.Call, v vdc.Place) error {
	if c.Caller.Tenant != v.Tenant {
		return errOurs
	}
	who := cmp.Or(c.Caller.UserID, c.Caller.CreatorID)
	if who == "" {
		return errOurs
	}
	held, err := authz.Load(c.Context(), c.DB, who, v.Tenant, time.Now())
	if err == nil && held.IsSuperAdmin() {
		err = errOurs
	}
	return err
}

// secret reads the Secret with the login of the database in the path, for its tenant.
func secret(c *api.Call, v vdc.Place) (*database, *k8s.Client, k8s.Object, error) {
	if err := ofTenant(c, v); err != nil {
		return nil, nil, nil, err
	}
	d, err := inVDC(v.ID).one(c.Context(), c.DB, c.Param("database"), "")
	if err == nil {
		err = d.usable()
	}
	if err == nil && d.Address == "" { // something else has it, and must not get this password
		err = errGone
	}
	if err != nil {
		return nil, nil, nil, err
	}
	client, err := d.reach(c)
	if err != nil {
		return nil, nil, nil, err
	}
	o, err := client.Get(c.Context(), k8s.Path(core, d.Namespace, "secrets", d.Object+"-login"))
	if k8s.IsNotFound(err) || err == nil && (!k8s.Ours(o) || k8s.Text(o, "metadata", "labels", label) != d.ID) {
		return nil, nil, nil, errGone
	}
	if err != nil {
		return nil, nil, nil, away(c, d, err)
	}
	return d, client, o, nil
}

func (d *database) tell(c *api.Call, password string) error {
	host := d.Address
	if a, err := netip.ParseAddr(host); err == nil {
		host = netip.AddrPortFrom(a, databasePort).String()
	} else {
		host += ":" + strconv.Itoa(databasePort)
	}
	uri := url.URL{Scheme: "postgresql", User: url.UserPassword(user, password), Host: host, Path: "/" + user, RawQuery: "sslmode=verify-ca"}
	c.W.Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusOK, data{map[string]string{"user": user, "password": password, "uri": uri.String()}})
}

func showPassword(c *api.Call, v vdc.Place) (*database, error) {
	d, _, o, err := secret(c, v)
	if err != nil {
		return nil, err
	}
	password, err := base64.StdEncoding.DecodeString(k8s.Text(o, "data", "password"))
	if err != nil || len(password) == 0 {
		return nil, errGone
	}
	return d, d.tell(c, string(password))
}

// resetPassword writes a new password. The operator gives it to PostgreSQL within a
// minute, and the old one works until then.
func resetPassword(c *api.Call, v vdc.Place) (*database, error) {
	d, client, _, err := secret(c, v)
	if err == nil {
		err = d.idle(c)
	}
	if err != nil {
		return nil, err
	}
	password := random(passwordLength)
	if _, err := client.WriteSecret(c.Context(), (shape{ID: d.ID, Namespace: d.Namespace, Name: d.Object}).login(password).Object); err != nil {
		_ = away(c, d, err) // for the log
		return nil, refuse(http.StatusServiceUnavailable, "UNKNOWN", "Nobody knows whether the password was changed. Show it to see which one holds", nil)
	}
	return d, d.tell(c, password)
}
