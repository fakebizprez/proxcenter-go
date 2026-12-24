package k8s

import (
	"maps"
	"strings"
	"unicode/utf16"
)

const (
	redacted = "[redacted]"
	maxNote  = 2000 // characters of an annotation that are shown
)

// SecretNote reports whether the key of an annotation sounds like a secret.
func SecretNote(key string) bool {
	key = strings.ToLower(key)
	if key == "kubectl.kubernetes.io/last-applied-configuration" {
		return true
	}
	for _, word := range []string{"token", "secret", "password", "passwd", "credential", "key"} {
		if strings.Contains(key, word) {
			return true
		}
	}
	return false
}

// Notes returns the annotations people may see. Long ones are cut.
func Notes(annotations map[string]string) map[string]string {
	out := make(map[string]string, len(annotations))
	for k, v := range annotations {
		if SecretNote(k) {
			continue
		}
		if short := Cut(v, maxNote); short != v {
			v = short + "...[truncated]"
		}
		out[k] = v
	}
	return out
}

// Cut returns the first n characters of a text, counted as JavaScript does.
func Cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	units := jsUnits(s)
	if len(units) <= n {
		return s
	}
	return string(utf16.Decode(units[:n]))
}

// Sanitize returns a copy of an object without what could be a secret: the
// values of Secrets and ConfigMaps, environment variables, and where volumes
// come from. A list is treated as the items in it.
func Sanitize(o Object) Object {
	out := Clone(o)
	sanitize(out, "")
	return out
}

func sanitize(o Object, listKind string) {
	kind := listKind
	if s := String(o, "kind"); s != "" {
		kind = s
	}
	kind = strings.ToLower(kind)

	itemKind, isList := strings.CutSuffix(kind, "list")
	if !isList {
		itemKind = ""
	}
	for _, item := range Items(o, "items") {
		if inner, ok := item.(Object); ok {
			sanitize(inner, itemKind)
		}
	}

	if meta := Map(o, "metadata"); meta != nil {
		delete(meta, "managedFields")
		if _, has := meta["annotations"]; has {
			notes := Object{}
			for k, v := range Notes(Texts(meta, "annotations")) {
				notes[k] = v
			}
			meta["annotations"] = notes
			if len(notes) == 0 {
				delete(meta, "annotations")
			}
		}
	}

	// Data that is not an object is no Secret the API server would store, and
	// is not shown either.
	hide := func(field, with string) {
		data, has := o[field]
		if !has || data == nil {
			return
		}
		hidden := Object{}
		for k := range Map(data) {
			hidden[k] = with
		}
		o[field] = hidden
	}
	switch kind {
	case "secret":
		hide("data", redacted)
		hide("stringData", redacted)
	case "configmap":
		if o["data"] == nil {
			o["data"] = Object{}
		}
		hide("data", "[hidden]")
		delete(o, "binaryData")
	case "persistentvolume":
		hideSources(Map(o, "spec"), volumeSources, pvSources)
	}

	// By shape and not by kind: an unknown workload has the same template.
	specs := []Object{Map(o, "spec", "template", "spec"), Map(o, "spec", "jobTemplate", "spec", "template", "spec")}
	if kind == "pod" {
		specs = append(specs, Map(o, "spec"))
	}
	for _, spec := range specs {
		for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
			for _, c := range Items(spec, field) {
				for _, e := range Items(c, "env") {
					if env := Map(e); env != nil && env["value"] != nil && env["value"] != "" {
						env["value"] = redacted
					}
				}
			}
		}
		for _, v := range Items(spec, "volumes") {
			hideSources(Map(v), volumeSources, podSources)
		}
	}
}

// hideSources replaces where a volume comes from, as far as it is there.
func hideSources(volume Object, tables ...map[string]func(Object) Object) {
	all := map[string]func(Object) Object{}
	for _, t := range tables {
		maps.Copy(all, t)
	}
	for source, replacement := range all {
		if old, has := volume[source]; has && old != nil {
			volume[source] = replacement(Map(old))
		}
	}
}

func fixed(pairs ...string) func(Object) Object {
	return func(Object) Object {
		o := Object{}
		for _, field := range pairs {
			o[field] = redacted
		}
		return o
	}
}

func driverOnly(old Object) Object {
	if d, has := old["driver"]; has {
		return Object{"driver": d}
	}
	return Object{}
}

var (
	volumeSources = map[string]func(Object) Object{
		"gcePersistentDisk": fixed("pdName"), "awsElasticBlockStore": fixed("volumeID"), "hostPath": fixed("path"),
		"glusterfs": fixed("endpoints", "path"), "nfs": fixed("server", "path"), "cinder": fixed("volumeID"),
		"cephfs":    func(Object) Object { return Object{"monitors": []any{redacted}} },
		"iscsi":     func(Object) Object { return Object{"targetPortal": redacted, "iqn": redacted, "lun": 0} },
		"fc":        fixed(),
		"azureFile": fixed("secretName", "shareName"), "vsphereVolume": fixed("volumePath"), "quobyte": fixed("registry", "volume"),
		"azureDisk": fixed("diskName", "diskURI"), "photonPersistentDisk": fixed("pdID"), "portworxVolume": fixed("volumeID"),
		"flexVolume": driverOnly,
	}
	podSources = map[string]func(Object) Object{
		"secret": fixed("secretName"), "configMap": fixed("name"), "projected": fixed(), "csi": driverOnly, "storageos": fixed(),
		"rbd": fixed("rbdImage"), "flocker": fixed(),
		"scaleIO": func(Object) Object {
			return Object{"gateway": redacted, "system": redacted, "volumeName": redacted, "secretRef": Object{"name": redacted}}
		},
	}
	pvSources = map[string]func(Object) Object{
		"rbd": fixed("image"), "flocker": fixed("datasetName"), "scaleIO": fixed("gateway", "system", "volumeName"),
		"local": fixed("path"), "storageos": fixed("volumeName"),
		"csi": func(old Object) Object { o := driverOnly(old); o["volumeHandle"] = redacted; return o },
	}
)
