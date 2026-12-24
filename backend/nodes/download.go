package nodes

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// templates lists the container templates a node can download.
func templates(c *api.Call) error {
	if err := c.Can("vm.view", authz.Connection(c.Param("id"))); err != nil {
		return err
	}
	r, err := open(c)
	if err != nil {
		return err
	}
	found, err := r.get(r.at("/aplinfo"))
	if err != nil {
		return err
	}
	return r.data(or(found, []any{}))
}

func downloadTemplate(c *api.Call) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	in, err := body(c)
	if err != nil {
		return err
	}
	id, storage := c.Param("id"), in.String("storage")
	on := authz.Connection(id)
	if storage != "" {
		on = authz.Storage(id, storage)
	}
	if err := c.Can("storage.upload", on); err != nil {
		return err
	}
	if !loose.Truthy(in["storage"]) || !loose.Truthy(in["template"]) {
		return api.Refuse(http.StatusBadRequest, "storage and template are required")
	}
	r, err := open(c)
	if err != nil {
		return err
	}
	storage = text(in["storage"])
	result, err := r.send(http.MethodPost, r.at("/aplinfo"), proxmox.Form{{"storage", storage}, {"template", text(in["template"])}})
	if err != nil {
		return err
	}
	r.recorded("import", storage, map[string]any{"node": r.node, "template": in["template"]})
	return c.JSON(http.StatusOK, map[string]any{"success": true, "data": result})
}

var digestLengths = map[string]int{"sha256": 64, "sha384": 96, "sha512": 128}

var hex = regexp.MustCompile(`^[0-9a-fA-F]+$`)

// checksum reads the digest a download must have. ok is false when it is half
// there or wrong.
func checksum(digest, algorithm any) (form proxmox.Form, ok bool) {
	if digest == nil && algorithm == nil {
		return nil, true
	}
	d, _ := digest.(string)
	a, _ := algorithm.(string)
	a = strings.ToLower(a)
	if n := digestLengths[a]; n == 0 || len(d) != n || !hex.MatchString(d) {
		return nil, false
	}
	return proxmox.Form{{"checksum", strings.ToLower(d)}, {"checksum-algorithm", a}}, true
}

func downloadURL(c *api.Call) error {
	id, node, storage := c.Param("id"), c.Param("node"), c.Param("storage")
	if err := c.Can("storage.upload", authz.Storage(id, storage)); err != nil {
		return err
	}
	in, err := body(c)
	if err != nil {
		return err
	}
	if !loose.Truthy(in["url"]) || !loose.Truthy(in["content"]) || !loose.Truthy(in["filename"]) {
		return api.Refuse(http.StatusBadRequest, "url, content and filename are required")
	}
	digest, ok := checksum(in["checksum"], in["checksumAlgorithm"])
	if !ok {
		return api.Refuse(http.StatusBadRequest, "checksum must be a hexadecimal digest and checksumAlgorithm one of sha256, sha384, sha512")
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	// The node fetches the address from inside the network of the provider.
	tenantText := "Download URL not available to a vDC tenant"
	if c.Caller.Kind == principal.Token {
		tenantText += " token"
		if u, err := url.Parse(text(in["url"])); err != nil || u.Scheme != "http" && u.Scheme != "https" {
			return api.Refuse(http.StatusForbidden, "Download URL not allowed for this token")
		}
	}
	if infra.Kind == tenant.IaaS {
		return api.Refuse(http.StatusForbidden, tenantText)
	}
	kind, name := text(in["content"]), text(in["filename"])
	if err := c.Tenants.CheckStorageWrite(c.Context(), c.Clusters(), infra, c.Caller.Tenant, id, storage, tenant.Upload{Filename: name, Content: &kind}); err != nil {
		return err
	}
	r, err := open(c)
	if err != nil {
		return err
	}
	verify := in["verifyCertificates"] != false
	form := proxmox.Form{{"url", text(in["url"])}, {"content", kind}, {"filename", name}, {"node", node}, {"storage", storage}, {"verify-certificates", map[bool]string{true: "1", false: "0"}[verify]}}
	result, err := r.download(storage, append(form, digest...))
	if err != nil {
		return err
	}
	r.recorded("update", storage, map[string]any{"node": node, "connectionId": id, "content": in["content"], "filename": in["filename"], "url": audit.Address(text(in["url"])),
		"operation": "download-url", "verifyCertificates": verify, "checksumVerified": digest != nil})
	return c.JSON(http.StatusOK, map[string]any{"success": true, "data": result})
}

// download checks the rights of the connection's token before it starts, because
// Proxmox does not say which one is missing.
func (r *request) download(storage string, form proxmox.Form) (any, error) {
	const guidance = "PVEAdmin alone does not authorize URL downloads. With token privilege separation enabled, check both the user and token ACLs."
	nodePath, storagePath := "/nodes/"+r.node, "/storage/"+storage
	var (
		work   sync.WaitGroup
		paths  = []string{"/", nodePath, storagePath}
		rights = make([]Row, len(paths))
		errs   = make([]error, len(paths))
	)
	for i, path := range paths {
		work.Go(func() {
			found, err := fetch[Row](r, proxmox.Request{Path: "/access/permissions?" + proxmox.Form{{"path", path}}.Encode()})
			rights[i], _ = found[path].(Row)
			errs[i] = err
		})
	}
	work.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	// The value only tells whether the right also counts below the path.
	has := func(i int, right string) bool { v := rights[i][right]; return v == 0.0 || v == 1.0 }
	var missing []string
	if !has(2, "Datastore.AllocateTemplate") {
		missing = append(missing, "Datastore.AllocateTemplate on "+storagePath)
	}
	if !has(1, "Sys.AccessNetwork") && !(has(0, "Sys.Audit") && has(0, "Sys.Modify")) {
		missing = append(missing, "Sys.AccessNetwork on "+nodePath+" (or both Sys.Audit and Sys.Modify on /)")
	}
	if len(missing) > 0 {
		return nil, api.Refuse(http.StatusForbidden, fmt.Sprintf("Cannot download to storage '%s' on node '%s': the connection's API token is missing %s. %s", storage, r.node, strings.Join(missing, " and "), guidance))
	}
	result, err := r.send(http.MethodPost, r.at("/storage/"+proxmox.Escape(storage)+"/download-url"), form)
	var status *proxmox.StatusError
	if errors.As(err, &status) && status.Status == http.StatusForbidden {
		err = api.Refuse(http.StatusForbidden, fmt.Sprintf("Proxmox refused the download to '%s' on '%s' after the permission check. Recheck Datastore.AllocateTemplate on %s and Sys.AccessNetwork on %s (or Sys.Audit and Sys.Modify on /). %s Original error: %s",
			storage, r.node, storagePath, nodePath, guidance, status.Message))
	}
	return result, err
}

var (
	ociTag       = regexp.MustCompile(`^\w[\w.-]{0,127}$`)
	ociComponent = regexp.MustCompile(`^[a-z\d]+(?:(?:[._]|__|-+)[a-z\d]+)*$`)
	ociLabel     = regexp.MustCompile(`^[a-zA-Z\d-]+$`)
	ociPort      = regexp.MustCompile(`^\d{1,5}$`)
	ociFile      = regexp.MustCompile(`^\w[\w.+-]{0,199}$`)
)

// repository reports whether s names an image without its tag: "nginx" or
// "registry.example.com:5000/team/app".
func repository(s string) bool {
	if len(s) > 512 {
		return false
	}
	parts := strings.Split(s, "/")
	if len(parts) > 1 && registry(parts[0]) {
		parts = parts[1:]
	}
	return !slices.ContainsFunc(parts, func(p string) bool { return !ociComponent.MatchString(p) })
}

func registry(s string) bool {
	host, port, has := strings.Cut(s, ":")
	if has && !ociPort.MatchString(port) {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !ociLabel.MatchString(label) || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

func imageReference(s string) bool {
	colon := strings.LastIndexByte(s, ':')
	return len(s) <= 512 && colon > strings.LastIndexByte(s, '/') && repository(s[:colon]) && ociTag.MatchString(s[colon+1:])
}

// images checks who may use an image registry through a storage.
func images(c *api.Call) error {
	if err := c.Can("storage.upload", authz.Storage(c.Param("id"), c.Param("storage"))); err != nil {
		return err
	}
	return c.NotIaaS()
}

func pullImage(c *api.Call) error {
	if err := images(c); err != nil {
		return err
	}
	in := anyBody(c)
	reference, file := strings.TrimSpace(in.String("reference")), strings.TrimSpace(in.String("filename"))
	if !imageReference(reference) {
		return api.Refuse(http.StatusBadRequest, "reference must be an OCI image with its tag, such as nginx:latest or registry.example.com:5000/team/app:1.2")
	}
	if file != "" && !ociFile.MatchString(file) {
		return api.Refuse(http.StatusBadRequest, "filename may only hold letters, digits, dots, dashes, plus signs and underscores")
	}
	r, err := open(c)
	if err != nil {
		return err
	}
	storage := c.Param("storage")
	details := map[string]any{"node": r.node, "connectionId": r.id, "reference": reference, "operation": "oci-pull"}
	form := proxmox.Form{{"reference", reference}}
	if file != "" {
		form.Add("filename", file)
		details["filename"] = file
	}
	result, err := r.send(http.MethodPost, r.at("/storage/"+proxmox.Escape(storage)+"/oci-registry-pull"), form)
	if err != nil {
		return r.registryError(err, fmt.Sprintf("Node '%s' could not start the pull of '%s'", r.node, reference))
	}
	r.recorded("import", storage, details)
	return c.JSON(http.StatusOK, map[string]any{"success": true, "data": result})
}

func imageTags(c *api.Call) error {
	if err := images(c); err != nil {
		return err
	}
	reference := strings.TrimSpace(c.R.URL.Query().Get("reference"))
	if !repository(reference) {
		return api.Refuse(http.StatusBadRequest, "reference must be an OCI repository such as nginx, library/nginx or registry.example.com:5000/team/app, without a tag")
	}
	r, err := open(c)
	if err != nil {
		return err
	}
	found, err := r.get(r.at("/query-oci-repo-tags?" + proxmox.Form{{"reference", reference}}.Encode()))
	if err != nil {
		return r.registryError(err, fmt.Sprintf("Node '%s' could not list the tags of '%s'; type the tag to pull the image", r.node, reference))
	}
	return r.data(slices.DeleteFunc(list(found), func(t any) bool { _, ok := t.(string); return !ok }))
}

// registryError says what a node could not do with an image registry.
func (r *request) registryError(err error, what string) error {
	var status *proxmox.StatusError
	if !errors.As(err, &status) {
		return err
	}
	switch {
	case status.Status == http.StatusNotImplemented:
		return api.Refuse(http.StatusNotImplemented, fmt.Sprintf("Node '%s' cannot pull from an OCI registry: this needs Proxmox VE 9.1 or later.", r.node))
	case status.Status == http.StatusForbidden:
		return api.Refuse(http.StatusForbidden, fmt.Sprintf("Proxmox refused the OCI registry request on node '%s'. The API token of the connection needs Sys.AccessNetwork on /nodes/%s and, to pull, Datastore.AllocateTemplate on the target storage. Original error: %s", r.node, r.node, status.Message))
	case status.Status >= 500:
		reason := status.Message
		if _, message, ok := pveAnswer(pveBody(reason)); ok && strings.TrimSpace(message) != "" {
			reason = strings.TrimSpace(message)
		}
		return api.Refuse(http.StatusBadGateway, what+": "+reason)
	}
	return err
}
