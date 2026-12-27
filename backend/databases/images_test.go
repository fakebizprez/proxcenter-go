package databases

import (
	"regexp"
	"strings"
	"testing"
)

func TestImages(t *testing.T) {
	form := regexp.MustCompile(`^ghcr\.io/cloudnative-pg/postgresql:\d+\.\d+-standard-trixie@sha256:[0-9a-f]{64}$`)
	for major, image := range images {
		// The operator reads the version from the tag, and Kubernetes takes the digest.
		if !form.MatchString(image) || !strings.HasPrefix(versionOf(image), major+".") {
			t.Errorf("%s is %s", major, image)
		}
		if newer(image) != "" {
			t.Errorf("there is a newer one than the newest: %s", newer(image))
		}
	}
	for image, want := range map[string]string{
		"ghcr.io/cloudnative-pg/postgresql:18.6-standard-trixie@sha256:0": versionOf(images["18"]),
		"mirror.test:5000/postgresql:17.2":                                versionOf(images["17"]),
		"ghcr.io/cloudnative-pg/postgresql:18.99-standard-trixie":         "",
		"ghcr.io/cloudnative-pg/postgresql:16.4":                          "", // no longer in the program
		"x":                                                               "",
	} {
		if got := newer(image); got != want {
			t.Errorf("%s: %q", image, got)
		}
	}
}
