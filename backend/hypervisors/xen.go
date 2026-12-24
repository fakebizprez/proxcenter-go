package hypervisors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// xen is an XCP-ng or XenServer pool, reached through Xen Orchestra or directly
// at the pool master. Both give the record of a machine, in their own forms.
type xen interface {
	address() string
	hosts(ctx context.Context) ([]object, error)
	machines(ctx context.Context) ([]object, error)
	machine(ctx context.Context, id string) (object, error)
	close(ctx context.Context)
}

func openXen(ctx context.Context, s Source) (xen, error) {
	if s.Pool() {
		return DialXAPI(ctx, s)
	}
	return &orchestra{newRemote("XO server", s.Insecure), strings.TrimSuffix(s.BaseURL, "/"), basic(s)}, nil
}

// orchestra is the REST API of Xen Orchestra.
type orchestra struct {
	remote remote
	url    string
	auth   string
}

func (o *orchestra) address() string       { return o.url }
func (o *orchestra) close(context.Context) { o.remote.close() }

func (o *orchestra) get(ctx context.Context, path string) (any, error) {
	res, raw, err := o.remote.send(ctx, 30*time.Second, http.MethodGet, o.url+"/rest/v0"+path, map[string]string{"Authorization": o.auth, "Accept": "application/json"}, "")
	if err != nil {
		return nil, err
	}
	if !good(res) {
		return nil, &Error{Message: "XO API error: " + res.Status, Status: res.StatusCode}
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil, failed("The XO server sent an answer that is not valid JSON")
	}
	return v, nil
}

func objectsOf(v any) []object {
	var out []object
	for _, i := range items(v) {
		if o, ok := i.(object); ok {
			out = append(out, o)
		}
	}
	return out
}

func (o *orchestra) hosts(ctx context.Context) ([]object, error) {
	v, err := o.get(ctx, "/hosts?fields=name_label,address,version")
	return objectsOf(v), err
}

func (o *orchestra) machines(ctx context.Context) ([]object, error) {
	const ask = "/vms?fields=uuid,name_label,power_state,CPUs,memory,os_version"
	v, err := o.get(ctx, ask+"&filter=type:VM")
	if err != nil { // an old server does not know the filter
		v, err = o.get(ctx, ask)
	}
	return slices.DeleteFunc(objectsOf(v), func(vm object) bool {
		_, named := vm["name_label"]
		return !truthy(vm["uuid"]) || !named
	}), err
}

func (o *orchestra) machine(ctx context.Context, id string) (object, error) {
	v, err := o.get(ctx, "/vms/"+url.PathEscape(id))
	vm, _ := v.(object)
	return vm, err
}

// XAPI is a session on a pool master.
type XAPI struct {
	URL     string
	remote  remote
	session string
}

// poolURL is the address of a pool master, which answers only on https.
func poolURL(address string) string {
	address = strings.TrimRight(strings.TrimSpace(address), "/")
	if len(address) >= 7 && strings.EqualFold(address[:7], "http://") {
		return "https://" + address[7:]
	}
	if len(address) >= 8 && strings.EqualFold(address[:8], "https://") {
		return address
	}
	return "https://" + address
}

// DialXAPI signs in to the pool master. Another member of the pool names the
// master in its refusal, but the password goes only where an operator said: a
// member could name any address.
func DialXAPI(ctx context.Context, s Source) (*XAPI, error) {
	x := &XAPI{URL: poolURL(s.BaseURL), remote: newRemote("pool master", s.Insecure)}
	if x.URL == "https://" {
		return nil, failed("XCP-ng pool master address is required")
	}
	raw, err := x.rpc(ctx, "session.login_with_password", s.User, s.Password, "2.0", "proxcenter")
	if err == nil && (json.Unmarshal(raw, &x.session) != nil || x.session == "") {
		err = failed("The pool master did not open a session")
	}
	if slave := (*Error)(nil); errors.As(err, &slave) && slave.Code == "HOST_IS_SLAVE" {
		slave.Message += ". This host is not the pool master: put the address of the master in the connection"
	}
	if err != nil {
		x.remote.close()
		return nil, err
	}
	return x, nil
}

func (x *XAPI) rpc(ctx context.Context, method string, params ...any) (json.RawMessage, error) {
	body, err := json.Marshal(object{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	res, raw, err := x.remote.send(ctx, time.Minute, http.MethodPost, x.URL+"/jsonrpc", map[string]string{"Content-Type": "application/json", "Accept": "application/json"}, string(body))
	if err != nil {
		return nil, err
	}
	var a struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message any `json:"message"`
			Data    any `json:"data"`
		} `json:"error"`
	}
	bad := json.Unmarshal(raw, &a)
	switch {
	case bad == nil && a.Error != nil:
		e := &Error{Code: either(str(a.Error.Message), "XAPI_ERROR")}
		e.Message = e.Code
		for _, d := range items(a.Error.Data) {
			e.Message += " " + loose.Text(d)
		}
		return nil, e
	case !good(res):
		return nil, &Error{Message: fmt.Sprintf("XAPI HTTP %s on %s", res.Status, method), Status: res.StatusCode}
	case bad != nil:
		return nil, failed("The pool master sent an answer that is not valid JSON")
	}
	return a.Result, nil
}

// Call runs a method in the session. out may be nil.
func (x *XAPI) Call(ctx context.Context, out any, method string, params ...any) error {
	raw, err := x.rpc(ctx, method, append([]any{x.session}, params...)...)
	if err != nil || out == nil {
		return err
	}
	if json.Unmarshal(raw, out) != nil {
		return failed("The pool master sent an odd answer to %s", method)
	}
	return nil
}

func (x *XAPI) address() string { return x.URL }

func (x *XAPI) close(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_, _ = x.rpc(ctx, "session.logout", x.session)
	x.remote.close()
}

func (x *XAPI) records(ctx context.Context, class string) ([]object, error) {
	var raw json.RawMessage
	if err := x.Call(ctx, &raw, class+".get_all_records"); err != nil {
		return nil, err
	}
	return members(raw)
}

func (x *XAPI) hosts(ctx context.Context) ([]object, error) { return x.records(ctx, "host") }

func (x *XAPI) machines(ctx context.Context) ([]object, error) {
	all, err := x.records(ctx, "VM")
	if err != nil {
		return nil, err
	}
	metrics := map[string]object{}
	if err := x.Call(ctx, &metrics, "VM_guest_metrics.get_all_records"); err != nil {
		return nil, err
	}
	var out []object
	for _, vm := range all {
		if truthy(vm["is_a_template"]) || truthy(vm["is_a_snapshot"]) || truthy(vm["is_control_domain"]) {
			continue
		}
		vm["os_version"] = metrics[str(vm["guest_metrics"])]["os_version"]
		out = append(out, vm)
	}
	slices.SortStableFunc(out, func(a, b object) int { return loose.Compare(str(a["name_label"]), str(b["name_label"])) })
	return out, nil
}

const noRef = "OpaqueRef:NULL"

// machine returns the record of a machine, with what the guest says in _guest.
func (x *XAPI) machine(ctx context.Context, id string) (object, error) {
	var ref string
	if err := x.Call(ctx, &ref, "VM.get_by_uuid", id); err != nil {
		return nil, err
	}
	var vm object
	if err := x.Call(ctx, &vm, "VM.get_record", ref); err != nil {
		return nil, err
	}
	if vm == nil {
		return nil, failed("The pool master sent an odd answer to VM.get_record")
	}
	vm["_ref"] = ref
	if metrics := str(vm["guest_metrics"]); metrics != "" && metrics != noRef {
		var guest object
		if x.Call(ctx, &guest, "VM_guest_metrics.get_record", metrics) == nil {
			vm["_guest"] = guest
		}
	}
	return vm, nil
}

func xenStatus(c *api.Call) error {
	s, err := view(c, "xcpng")
	if err != nil {
		return err
	}
	mode, backend := "xo", "XO server"
	if s.Pool() {
		mode, backend = "xapi", "pool master"
	}
	// A pool is shown by the address it was reached at.
	data := object{"status": "error", "host": strings.TrimSuffix(s.BaseURL, "/"), "mode": mode}
	var hosts []object
	x, err := openXen(c.Context(), s)
	if err == nil {
		defer x.close(c.Context())
		hosts, err = x.hosts(c.Context())
	}
	e := (*Error)(nil)
	if err != nil && !errors.As(err, &e) {
		return err
	}
	switch {
	case err == nil:
		version := "XO/XOA"
		if s.Pool() {
			version = "XCP-ng"
			if len(hosts) > 0 {
				software := hosts[0]["software_version"]
				version = strings.TrimSpace(either(strings.TrimSpace(str(at(software, "product_brand"))), "XCP-ng") + " " + str(at(software, "product_version")))
			}
		}
		data = object{"status": "online", "host": x.address(), "mode": mode, "hostCount": len(hosts), "version": version}
	case e.Code == "SESSION_AUTHENTICATION_FAILED" || e.Status == http.StatusUnauthorized:
		data["status"], data["warning"] = "auth_error", "Invalid credentials"
	case e.Status != 0 && !s.Pool():
		data["warning"] = fmt.Sprintf("XO returned HTTP %d", e.Status)
	case e.Status != 0 || e.Code != "":
		data["warning"] = e.Message
	case e.Timeout:
		return api.Refuse(http.StatusGatewayTimeout, "Connection timeout")
	default:
		c.Log.Warn("a Xen pool did not answer", "connection", s.ID, "error", err)
		return api.Refuse(http.StatusBadGateway, backend+" unreachable")
	}
	return c.JSON(http.StatusOK, object{"data": data})
}

func xenList(c *api.Call) error {
	s, err := view(c, "xcpng")
	if err != nil {
		return err
	}
	x, err := openXen(c.Context(), s)
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	defer x.close(c.Context())
	found, err := x.machines(c.Context())
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	vms := []object{}
	for _, vm := range found {
		power := either(str(vm["power_state"]), "Halted")
		o := object{"vmid": vm["uuid"], "name": pick(vm["name_label"], vm["uuid"]), "status": status(power, "Running", "Suspended"), "power_state": power}
		cpus, memory := num(at(vm, "CPUs", "number"), at(vm, "CPUs", "max")), num(at(vm, "memory", "size"), dynamicMemory(vm))
		if s.Pool() {
			cpus, memory = num(vm["VCPUs_at_startup"], 1.0), num(vm["memory_static_max"])
		}
		some(o, "cpu", cpus)
		some(o, "memory_size_MiB", mebibytes(memory))
		some(o, "guest_OS", str(at(vm, "os_version", "name"), at(vm, "os_version", "distro")))
		vms = append(vms, o)
	}
	return c.JSON(http.StatusOK, object{"data": object{"vms": vms, "connectionName": s.Name}})
}

// dynamicMemory is the upper end of the range Xen Orchestra gives.
func dynamicMemory(vm object) any {
	if l := items(at(vm, "memory", "dynamic")); len(l) > 1 {
		return l[1]
	}
	return nil
}

// xenSystem names the system of a guest. Without tools in the guest, the
// template it was made from says it, and viridian is set only for Windows.
func xenSystem(vm object) string {
	reported := vm["os_version"]
	if str(at(reported, "name"), at(reported, "distro")) == "" {
		reported = at(vm, "_guest", "os_version")
	}
	if name := str(at(reported, "name"), at(reported, "distro")); name != "" {
		return name
	}
	if template := strings.TrimSpace(str(at(pick(vm["other_config"], vm["other"]), "base_template_name"))); template != "" && !strings.EqualFold(template, "other install media") {
		return template
	}
	if label := strings.TrimSpace(str(vm["reference_label"])); label != "" {
		return pattern(`[-_]+`).ReplaceAllString(label, " ")
	}
	viridian := at(vm, "platform", "viridian")
	if viridian == nil {
		viridian = vm["viridian"]
	}
	if viridian == true || viridian == "true" {
		return "Windows"
	}
	return ""
}

func xenMachine(c *api.Call) error {
	s, err := view(c, "xcpng")
	if err != nil {
		return err
	}
	id := c.Param("vmid")
	if !prismID.MatchString(id) {
		return api.Refuse(http.StatusNotFound, "VM not found")
	}
	x, err := openXen(c.Context(), s)
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	defer x.close(c.Context())
	vm, err := x.machine(c.Context(), id)
	if e := (*Error)(nil); errors.As(err, &e) && (e.Status == http.StatusNotFound && !s.Pool() || e.Code == "UUID_INVALID" || e.Code == "HANDLE_INVALID") {
		return api.Refuse(http.StatusNotFound, "VM not found")
	}
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	power := either(str(vm["power_state"]), "Halted")
	cpus := num(at(vm, "CPUs", "number"), at(vm, "CPUs", "max"), vm["VCPUs_at_startup"], vm["VCPUs_max"])
	networks, disks := []object{}, []object{}
	for i, ref := range items(vm["VIFs"]) {
		networks = append(networks, object{"label": fmt.Sprintf("VIF %d", i), "macAddress": "", "network": ref, "connected": true})
	}
	for _, ref := range items(vm["VBDs"]) {
		if ref, ok := ref.(string); ok {
			disks = append(disks, object{"label": fmt.Sprintf("VBD %d", len(disks)), "capacityBytes": 0, "fileName": ref, "thinProvisioned": false})
		}
	}
	tags := any([]any{})
	if truthy(vm["tags"]) {
		tags = vm["tags"]
	}
	uuid, name := either(str(vm["uuid"]), id), str(vm["name_label"])
	return c.JSON(http.StatusOK, object{"data": object{
		"vmid": uuid, "name": either(name, id), "guestOS": xenSystem(vm), "numCPU": cpus, "numCoresPerSocket": 1, "sockets": cpus,
		"memoryMB": mebibytes(num(at(vm, "memory", "size"), dynamicMemory(vm), vm["memory_static_max"])),
		"firmware": either(str(at(vm, "boot", "firmware"), at(vm, "HVM_boot_params", "firmware")), "bios"), "annotation": str(vm["name_description"]),
		"powerState": power, "status": status(power, "Running", "Suspended"), "uuid": uuid,
		"ipAddress": str(vm["mainIpAddress"], at(vm, "addresses", "0/ipv4/0"), at(vm, "_guest", "networks", "0/ipv4/0")), "hostName": name,
		"committed": 0, "uncommitted": 0, "provisioned": 0, "disks": disks, "networks": networks, "snapshotCount": len(items(vm["snapshots"])),
		"connectionId": s.ID, "connectionName": s.Name, "tags": tags,
	}})
}
