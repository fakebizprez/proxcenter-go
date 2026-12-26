package databases

import (
	"maps"
	"slices"
	"strconv"
	"strings"
)

// images are the versions of PostgreSQL that a tenant can choose, by their major
// version. They are the “standard” images of CloudNativePG on Debian 13, each with the
// digest that ghcr.io gave for the tag on 26 December 2026. To take a newer one, change
// both. Nothing restarts by that: a person installs it for each database.
var images = map[string]string{
	"17": "ghcr.io/cloudnative-pg/postgresql:17.12-standard-trixie@sha256:dc2d793bc3dcadc6b956ebe666f0f16e56e8112feda6d3940b9f7d6f37cd7e8b",
	"18": "ghcr.io/cloudnative-pg/postgresql:18.7-standard-trixie@sha256:098d55e73d851849dc7eb0cc4d7f2c93c33c57696bcccccedbde746641e21b54",
	"19": "ghcr.io/cloudnative-pg/postgresql:19.0-standard-trixie@sha256:3cf030e4f55fe5cc8f1ca8b8cd8ae0de8f6a3e532500a6d6e4c13131e99f559c",
}

func versions() []string { return slices.Sorted(maps.Keys(images)) }

// versionOf reads the version out of an image, such as “18.7”.
func versionOf(image string) string {
	_, tag, _ := strings.Cut(image[strings.LastIndex(image, "/")+1:], ":")
	version, _, _ := strings.Cut(tag, "-")
	return version
}

func major(image string) string {
	v, _, _ := strings.Cut(versionOf(image), ".")
	return v
}

// newer returns the version of PostgreSQL that is there for an image, or "" when it
// has the newest of its major version.
func newer(image string) string {
	have := strings.Split(versionOf(image), ".")
	there := versionOf(images[major(image)])
	_, minor, _ := strings.Cut(there, ".")
	a, err := strconv.Atoi(have[len(have)-1])
	b, err2 := strconv.Atoi(minor)
	if len(have) != 2 || err != nil || err2 != nil || a >= b {
		return ""
	}
	return there
}
