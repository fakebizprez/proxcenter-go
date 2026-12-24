package filerestore

import (
	"regexp"
	"strconv"
	"strings"
)

const windows = "windows"

const folderArchive = ".pxar.didx"

func isHome(p string) bool { return p == "~" || strings.HasPrefix(p, "~/") }

// segments are the names in a path with "/", without the empty and "." ones.
func segments(p string) []string {
	out := []string{}
	for _, s := range strings.Split(p, "/") {
		if s != "" && s != "." {
			out = append(out, s)
		}
	}
	return out
}

// climbs reports whether a path leads out of its folder, on either system.
func climbs(p string) bool {
	for _, s := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if s == ".." {
			return true
		}
	}
	return false
}

func baseName(p string) string {
	all := segments(p)
	if len(all) == 0 {
		return ""
	}
	return all[len(all)-1]
}

// inside returns the path of an item within the file system of the guest, nil
// when it names no file system. From Proxmox VE a path starts with the archive,
// and for a disk also with its partition ("/x.img.fidx/part/1") or volume
// ("/x.img.fidx/lvm/group/name").
func inside(kind, item string) []string {
	all := segments(item)
	if kind == "pbs" {
		return all
	}
	root := 0
	switch {
	case len(all) == 0:
		return nil
	case strings.HasSuffix(all[0], folderArchive):
		root = 1
	case strings.HasSuffix(all[0], ".img.fidx"):
		root = 3
		if len(all) > 1 && all[1] == "lvm" {
			root = 4
		}
	default:
		return nil
	}
	return all[min(root, len(all)):]
}

// restorable reports whether an item is within a file system. The root of one
// would replace the whole guest, which is a full restore.
func restorable(kind, item string) bool { return len(inside(kind, item)) > 0 }

var driveAlone = regexp.MustCompile(`^[A-Za-z]:$`)

// join adds a path with "/" to a folder of the guest.
func join(system, folder, rel string) string {
	names := segments(rel)
	if system != windows {
		folder = strings.TrimRight(folder, "/")
		if len(names) == 0 {
			if folder == "" {
				return "/"
			}
			return folder
		}
		return folder + "/" + strings.Join(names, "/")
	}
	folder = strings.TrimRight(folder, `\/`)
	if len(names) == 0 {
		if driveAlone.MatchString(folder) {
			folder += `\`
		}
		return folder
	}
	return folder + `\` + strings.Join(names, `\`)
}

// target returns where an entry goes. rel is its path from the folder of the
// item on.
func (d destination) target(system, kind, item, rel string) string {
	if d.Mode == "custom" {
		return join(system, d.Path, rel)
	}
	parent := inside(kind, item)
	if len(parent) > 0 {
		parent = parent[:len(parent)-1]
	}
	folder := "/" + strings.Join(parent, "/")
	if system == windows {
		drive := d.Drive
		if drive == "" {
			drive = "C"
		}
		folder = strings.ToUpper(drive[:1]) + `:\` + strings.Join(parent, `\`)
	}
	return join(system, folder, rel)
}

// split returns the folder and the name of a path in the guest. The folder
// ends with its separator.
func split(system, p string) (folder, name string) {
	separator := "/"
	if system == windows {
		separator = `\`
	}
	at := strings.LastIndex(p, separator) + 1
	return p[:at], p[at:]
}

func folderOf(system, p string) string {
	folder, _ := split(system, p)
	if system != windows {
		if folder = strings.TrimRight(folder, "/"); folder == "" {
			return "/"
		}
		return folder
	}
	folder = strings.TrimRight(folder, `\`)
	if driveAlone.MatchString(folder) {
		folder += `\`
	}
	return folder
}

const mostCopies = 1000

// copyName returns the n-th name to try for a copy next to a file.
func copyName(system, p, prefix string, n int) string {
	folder, name := split(system, p)
	if n > 0 {
		dot := strings.LastIndex(name, ".")
		if dot <= 0 {
			dot = len(name)
		}
		name = name[:dot] + "-" + strconv.Itoa(n) + name[dot:]
	}
	return folder + prefix + name
}
