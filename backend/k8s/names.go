package k8s

import "regexp"

var (
	objectName    = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._:-]{0,251}[A-Za-z0-9])?$`)
	namespaceName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ValidName reports whether a name can be one of an object. It never has a
// slash, which the API server would take for another step in the path.
func ValidName(s string) bool { return objectName.MatchString(s) }

// ValidNamespace reports whether a name can be one of a namespace.
func ValidNamespace(s string) bool { return namespaceName.MatchString(s) }

// DatabaseSpaces is how the namespaces begin that hold the databases of tenants. Only
// backend/databases makes, changes and deletes them.
const DatabaseSpaces = "pxc-db-"

// ValidRef reports whether both can go into a path. Either may be empty.
func ValidRef(namespace, name string) bool {
	return (namespace == "" || ValidNamespace(namespace)) && (name == "" || ValidName(name))
}

var dnsName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

// ValidObject reports whether a name can be one of most objects: a DNS name.
// Roles and a few others may have more characters: see ValidName.
func ValidObject(s string) bool { return len(s) <= 253 && dnsName.MatchString(s) }
