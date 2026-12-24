package engine

import (
	"fmt"

	"slices"
	"strings"
	"time"
)

// When virt-v2v finds no system on the disks, this looks at them with guestfish
// and says why, as far as it can tell for a Windows.

var (
	likeLinux    = []string{"etc", "bin", "share", "local", "src", "log", "run", "spool"}
	linuxFiles   = []string{"etc/fstab", "etc/hosts", "grub/menu.lst", "grub/grub.conf", "grub2/grub.cfg"}
	windowsFiles = []string{"/windows", "/windows/system32", "/windows/system32/config", "/windows/system32/cmd.exe"}
)

// inspectScript prints what is on the disks. format is "" for one that libguestfs
// finds out itself.
func inspectScript(disks []string, format string) string {
	adds := make([]string, len(disks))
	for i, d := range disks {
		adds[i] = "-a " + q(d)
	}
	if format != "" {
		format = " --format=" + format
	}
	return `(
export LIBGUESTFS_BACKEND=direct
g() { timeout 60 guestfish --remote -- "$@" 2>&1; }
one() { tr '\n' ' ' | cut -c1-300; }
if ! eval "$(timeout 60 guestfish --listen --ro` + format + " " + strings.Join(adds, " ") + ` 2>/dev/null)" || [ -z "$GUESTFISH_PID" ]; then echo "error the libguestfs appliance could not be opened"; exit 0; fi
if ! out=$(g run); then echo "error $(echo "$out" | one)"; g exit >/dev/null; exit 0; fi
fses=$(g list-filesystems | awk -F': ' '$2=="ntfs"{print $1}')
for dev in $fses; do
  echo "fs $dev"
  if ! out=$(g mount-ro "$dev" /); then echo "mount $dev failed $(echo "$out" | one)"; continue; fi
  echo "root $dev $(g ls / | head -n 80 | tr '\n' '/')"
  for n in ` + strings.Join(likeLinux, " ") + `; do [ "$(g is-dir "/$n")" = true ] && echo "dir $dev /$n"; done
  for f in ` + strings.Join(linuxFiles, " ") + `; do [ "$(g is-file "/$f")" = true ] && echo "file $dev /$f"; done
  for p in ` + strings.Join(windowsFiles, " ") + `; do
    if ! r=$(g case-sensitive-path "$p"); then echo "path $dev $p error $(echo "$r" | one)"; continue; fi
    if [ "$(g is-dir "$r")" = true ]; then t=dir
    elif [ "$(g is-file "$r")" = true ]; then t=file
    elif [ "$(g is-symlink "$r")" = true ]; then t="link $(g readlink "$r" | one)"
    elif [ "$(g exists "$r")" = true ]; then t=other
    else t=missing; fi
    echo "path $dev $p $r $t"
  done
  g umount-all >/dev/null
done
echo end
g exit >/dev/null
)`
}

// pathFact is what was found at a path of a Windows.
type pathFact struct{ at, kind, err string }

type fileSystem struct {
	device, unread string // why it cannot be mounted
	top            []string
	names          []string // folders and files that a Linux has
	paths          map[string]pathFact
}

func (f fileSystem) has(names ...string) bool {
	for _, n := range names {
		if !slices.Contains(f.names, n) {
			return false
		}
	}
	return true
}

func readInspection(report string) (all []*fileSystem, failure string, whole bool) {
	of := func(device string) *fileSystem {
		if i := slices.IndexFunc(all, func(f *fileSystem) bool { return f.device == device }); i >= 0 {
			return all[i]
		}
		f := &fileSystem{device: device, paths: map[string]pathFact{}}
		all = append(all, f)
		return f
	}
	for line := range strings.SplitSeq(report, "\n") {
		line = strings.TrimSpace(line)
		if why, ok := strings.CutPrefix(line, "error"); ok && (why == "" || why[0] == ' ') {
			failure = strings.TrimSpace(why)
			continue
		}
		whole = whole || line == "end"
		words := strings.Split(line, " ")
		if len(words) < 2 || !strings.HasPrefix(words[1], "/dev/") {
			continue
		}
		f, rest := of(words[1]), words[2:]
		text := strings.Join(rest, " ")
		switch words[0] {
		case "mount":
			_, f.unread, _ = strings.Cut(text, " ")
			f.unread = strings.TrimSpace(f.unread)
		case "root":
			for name := range strings.SplitSeq(text, "/") {
				if name = strings.TrimSpace(name); name != "" {
					f.top = append(f.top, name)
				}
			}
		case "dir", "file":
			f.names = append(f.names, strings.TrimPrefix(strings.Join(rest[:min(1, len(rest))], ""), "/"))
		case "path":
			if len(rest) == 0 || rest[0] == "" {
				continue
			}
			fact := pathFact{}
			if len(rest) > 1 {
				fact.at = rest[1]
			}
			fact.kind = strings.TrimSpace(strings.Join(rest[min(2, len(rest)):], " "))
			if fact.at == "error" {
				fact = pathFact{err: fact.kind, kind: "error"}
			}
			f.paths[rest[0]] = fact
		}
	}
	return all, failure, whole
}

func onC(path string) string { return "C:" + strings.ReplaceAll(path, "/", `\`) }

// linuxLike says what makes libguestfs take a Windows for a Linux, or "".
func (f fileSystem) linuxLike() string {
	for _, grub := range linuxFiles[2:] {
		if f.has(grub) {
			return onC("/"+grub) + " exists, which libguestfs takes for a Linux /boot"
		}
	}
	switch {
	case f.has("etc", "bin") && (f.has("etc/fstab") || f.has("etc/hosts")):
		file := `etc\hosts`
		if f.has("etc/fstab") {
			file = `etc\fstab`
		}
		return "the root of C: holds the folders etc and bin and the file " + file + ", which libguestfs takes for a Linux system"
	case f.has("etc", "bin", "share") && !f.has("local") && !f.has("etc/fstab"):
		return "the root of C: holds the folders etc, bin and share, which libguestfs takes for a Linux /usr/local"
	case f.has("bin", "local", "share", "src") && !f.has("etc/fstab"):
		return "the root of C: holds the folders bin, local, share and src, which libguestfs takes for a Linux /usr"
	case f.has("log", "run", "spool"):
		return "the root of C: holds the folders log, run and spool, which libguestfs takes for a Linux /var"
	}
	return ""
}

// oddWindows says what is odd about the folders of a Windows, or "".
func (f fileSystem) oddWindows() string {
	for _, path := range windowsFiles {
		fact, known := f.paths[path]
		if !known {
			return ""
		}
		shown, wanted, name := onC(path), "dir", "folder"
		if fact.at != "" {
			shown = onC(fact.at)
		}
		if strings.HasSuffix(path, ".exe") {
			wanted, name = "file", "plain file"
		}
		switch target, link := strings.CutPrefix(fact.kind, "link"); {
		case fact.kind == "error":
			return shown + " cannot be read (" + fact.err + ")"
		case fact.kind == wanted:
		case fact.kind == "missing":
			return shown + " is missing"
		case link:
			if target = strings.TrimSpace(target); target != "" {
				target = " (" + target + ")"
			}
			return shown + " is a reparse point" + target + ", not a " + name
		default:
			return shown + " is not a " + name
		}
	}
	return ""
}

// describeInspection says why no system was found. subject is what looked for it.
func describeInspection(report, subject string) string {
	all, failure, whole := readInspection(report)
	head := subject + " found no operating system"
	switch {
	case failure != "":
		return head + ", and the disks could not be examined: " + failure
	case all == nil && whole:
		return head + ": no NTFS filesystem on the disks"
	case all == nil:
		return head + ", and the examination of the disks stopped before it could say why"
	}
	at := slices.IndexFunc(all, func(f *fileSystem) bool {
		w, known := f.paths["/windows"]
		return known && w.kind != "missing"
	})
	if at < 0 {
		var unread, seen []string
		for _, f := range all {
			if f.unread != "" {
				unread = append(unread, fmt.Sprintf("%s could not be mounted (%s)", f.device, f.unread))
			}
			top := strings.Join(f.top[:min(len(f.top), 12)], ", ")
			if top == "" {
				top = "empty"
			}
			seen = append(seen, f.device+" ("+top+")")
		}
		if unread != nil {
			return head + ": " + strings.Join(unread, "; ")
		}
		return head + ": none of the NTFS filesystems holds a Windows folder: " + strings.Join(seen, "; ")
	}
	f := all[at]
	if why := f.linuxLike(); why != "" {
		return head + ": on " + f.device + ", " + why + ", so it never looks for Windows there. Rename or move them in the source guest, then migrate again"
	}
	if why := f.oddWindows(); why != "" {
		return head + ": on " + f.device + ", " + why + ", and libguestfs only recognises Windows when the folders and cmd.exe are plain ones"
	}
	return head + ", though " + f.device + ` holds a Windows folder that looks right (C:\Windows\System32, its config folder and cmd.exe are all there). Root of ` + f.device + ": " + strings.Join(f.top[:min(len(f.top), 40)], ", ")
}

const (
	inspectTime  = 3 * time.Minute
	inspectEvery = 3 * time.Second
)

// inspect looks at disks on the node, and returns "" when it cannot tell.
func (n *node) inspect(folder string, disks []string) string {
	if len(disks) == 0 {
		return ""
	}
	out, done := q(folder+"/inspect-probe.txt"), q(folder+"/inspect-probe.done")
	defer func() { n.sh("rm -f "+out+" "+done, 0) }()
	if r := n.sh("mkdir -p "+q(folder)+" && rm -f "+out+" "+done+" && nohup bash -c "+q(inspectScript(disks, "")+" > "+out+" 2>&1; echo done > "+done)+" > /dev/null 2>&1 &", 0); !r.Success {
		return ""
	}
	for start := time.Now(); time.Since(start) < inspectTime; {
		if n.sleep(inspectEvery) != nil {
			return ""
		}
		if n.read("cat "+done+" 2>/dev/null || echo RUNNING") != "done" {
			continue
		}
		if r := n.sh("cat "+out+" 2>/dev/null", 0); r.Success {
			return describeInspection(r.Output, "Guest inspection")
		}
		return ""
	}
	return ""
}
