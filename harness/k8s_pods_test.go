package harness

import (
	"fmt"
	"strings"
	"testing"
)

func init() {
	for name, steps := range map[string][]Step{"k8s-exec": kbExec(), "k8s-files": kbFiles(), "k8s-shells": kbShells()} {
		scenarios[name], licensed[name] = steps, true
	}
}

const (
	kbEarly    = "Go checks the permission before the request."
	kbNoBefore = "Go refuses who has no right to open a terminal in the cluster. Node answers that no container has a shell."
)

// kbRuns says what a command in a container gives.
func kbRuns(f func(command []string) KubeRun) func(testing.TB, *Side) {
	return kbOn(func(k *Kube) { k.exec = func(_ string, command []string) KubeRun { return f(command) } })
}

func kbGives(run KubeRun) func(testing.TB, *Side) {
	return kbRuns(func([]string) KubeRun { return run })
}

const kbNoShell = `OCI runtime exec failed: exec failed: unable to start container process: exec: "sh": executable file not found in $PATH: unknown`

func kbPodAccess(on string) func(testing.TB, *Side) {
	return tnSQL(`INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ('k8s.podAccess', 'default', '{"enabled": ` + on + `}', now()) ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`)
}

func kbExec() []Step {
	open := func(name, as, namespace, pod, container string, status int, extra ...any) Step {
		body := obj{"namespace": namespace, "pod": pod, "container": container}
		for i := 0; i < len(extra); i += 2 {
			body[extra[i].(string)] = extra[i+1]
		}
		return tnSend(name, as, "POST", kbOne+"/exec", body, status)
	}
	web := func(name, as string, status int, extra ...any) Step {
		return open(name, as, "shop", "web-2-a", "web", status, extra...)
	}
	const pod = "GET /api/v1/namespaces/shop/pods/web-2-a"
	return append(kbStage("nobody", "acme", "viewer", "far", "reader", "member", "owner", "outsider"),
		web("visitor", "", 401),
		web("no rights", "nobody", 403),
		web("a viewer", "viewer", 403),
		web("a grant on another cluster", "far", 403),
		web("another tenant", "acme", 404),
		web("a project viewer", "reader", 403),
		web("a project of another cluster", "outsider", 403),
		web("a token", "", 401).tnBefore(tnTokens("writes: k8s:read k8s:write")).tnWith("writes"),
		tnSend("a viewer asks for nothing", "viewer", "POST", kbOne+"/exec", obj{}, 400).tnBut("status", kbEarly, "body.error", kbEarly, "database.audit_logs.added.0.details.httpStatus", kbEarly, "database.audit_logs.added.0.error_message", kbEarly),
		tnSend("no target", "admin", "POST", kbOne+"/exec", obj{}, 400),
		tnRaw("no JSON", "admin", "POST", kbOne+"/exec", "{", 400),
		tnRaw("a list", "admin", "POST", kbOne+"/exec", "[1]", 400),
		open("a namespace that moves", "admin", "a/../b", "web-2-a", "web", 400),
		open("a pod with a query", "admin", "shop", "web?x=1", "web", 400),
		open("a container in capitals", "admin", "shop", "web-2-a", "Web", 400),
		web("another shell", "admin", 400, "shell", "zsh"),
		web("a shell that is a number", "admin", 400, "shell", 1),
		tnSend("no such cluster", "admin", "POST", kbPath+"/none/exec", obj{"namespace": "shop", "pod": "web-2-a", "container": "web"}, 404),
		web("open as admin", "admin", 200),
		web("open with bash", "admin", 200, "shell", "bash"),
		web("open with an empty shell", "admin", 200, "shell", ""),
		web("open as a member", "member", 200, "shell", "ash"),
		web("open as an owner", "owner", 200, "shell", nil),
		open("a member elsewhere", "member", "side", "lone", "web", 403),
		open("a pod that is gone", "admin", "shop", "none", "web", 404),
		open("another container", "admin", "shop", "web-2-a", "none", 404),
		open("a debug container", "admin", "shop", "web-2-a", "debug", 404),
		open("a container that has ended", "admin", "shop", "web-2-a", "sidecar", 409),
		open("a container that waits", "admin", "shop", "web-2-b", "web", 409),
		web("no such shell", "admin", 409, "shell", "bash").tnBefore(kbGives(KubeRun{Failure: kbNoShell})),
		web("a shell that fails", "admin", 502).tnBefore(kbGives(KubeRun{Exit: 1})),
		web("the runtime fails", "admin", 502).tnBefore(kbGives(KubeRun{Failure: "something else"})),
		web("the cluster refuses to run it", "admin", 502).tnBefore(kbGives(KubeRun{Refused: 403})),
		web("the cluster refuses to show the pod", "admin", 403).tnBefore(kbRefuse(pod, 403)),
		web("the cluster does not take the credential", "admin", 502).tnBefore(kbRefuse(pod, 401)),
		web("the cluster fails", "admin", 502).tnBefore(kbRefuse(pod, 500)),
		web("turned off", "admin", 403).tnBefore(tnBoth(kbRefuse(pod, 0), kbPodAccess("false"))),
		web("turned off for a member", "member", 403),
		web("the cluster is down", "admin", 502).tnBefore(tnBoth(kbPodAccess("true"), kbOn(func(k *Kube) { k.Down(true) }))),
	)
}

func kbFiles() []Step {
	const target = "?namespace=shop&pod=web-2-a&container=web"
	list := func(name, as, path string, status int) Step {
		return tnGet(name, as, kbOne+"/files"+target+path, status)
	}
	read := func(name, as, path string, status int) Step {
		return tnGet(name, as, kbOne+"/files/download"+target+path, status)
	}
	listing := strings.Join([]string{
		"directory/4096/1767323045/drwxr-xr-x/src", "directory/4096/1767323045/drwxr-xr-x/.git", "regular file/12/1767323045/-rw-r--r--/b.txt", "regular empty file/0/0/-rw-r--r--/A.txt",
		"symbolic link/7/1767323045/lrwxrwxrwx/link", "fifo/0/1767323045/prw-r--r--/pipe", "regular file/5/1767323045/-rw-r--r--/with/slash", "regular file/5/x/-rw-r--r--/no time",
		"regular file/x/1/-rw-r--r--/no size", "too/few", "", "regular file/5/1767323045.5/-rw-r--r--/é", "regular file/5/1767323045/-rw-r--r--/", "regular file/5/1767323045/-rw-r--r--/\xff",
	}, "\n") + "\n"
	many := func(n, long int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "regular file/1/1/-/%04d%s\n", i, strings.Repeat("x", long))
		}
		return b.String()
	}
	return append(kbStage("nobody", "acme", "viewer", "far", "reader", "member"),
		list("visitor lists", "", "", 401),
		list("no rights to list", "nobody", "", 403),
		list("a viewer lists", "viewer", "", 403),
		list("a grant on another cluster lists", "far", "", 403),
		list("another tenant lists", "acme", "", 404),
		list("a project viewer lists", "reader", "", 403),
		list("a token lists", "", "", 401).tnBefore(tnTokens("reads: k8s:read")).tnWith("reads"),
		tnGet("a viewer lists nothing", "viewer", kbOne+"/files", 400).tnBut("status", kbEarly, "body.error", kbEarly),
		tnGet("no target to list", "admin", kbOne+"/files", 400),
		list("a relative path", "admin", "&path=etc", 400),
		list("a path with a zero", "admin", "&path=/a%00b", 400),
		list("a long path", "admin", "&path=/"+strings.Repeat("a", 4096), 400),
		list("the root", "admin", "", 200).tnBefore(kbGives(KubeRun{Stdout: listing})),
		list("a member lists", "member", "&path=/etc//./x/../ssl/", 200),
		tnGet("a member lists elsewhere", "member", kbOne+"/files?namespace=side&pod=lone&container=web", 403),
		list("above the root", "admin", "&path=/../../$(id)", 200).tnBefore(kbGives(KubeRun{})),
		list("a thousand", "admin", "&path=/many", 200).tnBefore(kbGives(KubeRun{Stdout: many(1001, 0)})),
		list("too much", "admin", "&path=/long", 502).tnBefore(kbGives(KubeRun{Stdout: many(600, 1000)})),
		list("nothing there", "admin", "&path=/none", 404).tnBefore(kbGives(KubeRun{Exit: 4, Stderr: "hush"})),
		list("no directory", "admin", "&path=/file", 409).tnBefore(kbGives(KubeRun{Exit: 3})),
		list("a command that fails", "admin", "&path=/x", 502).tnBefore(kbGives(KubeRun{Exit: 127})),
		list("no shell", "admin", "", 409).tnBefore(kbGives(KubeRun{Failure: kbNoShell})),
		list("the runtime fails", "admin", "", 502).tnBefore(kbGives(KubeRun{Failure: "something else"})),
		list("the cluster refuses", "admin", "", 403).tnBefore(kbGives(KubeRun{Refused: 403})),
		list("the cluster has no such container", "admin", "", 404).tnBefore(kbGives(KubeRun{Refused: 400})),
		list("the cluster fails", "admin", "", 502).tnBefore(kbGives(KubeRun{Refused: 500})),
		read("visitor reads", "", "&path=/f", 401),
		read("a viewer reads", "viewer", "&path=/f", 403),
		read("another tenant reads", "acme", "&path=/f", 404),
		read("a token reads", "", "&path=/f", 401).tnWith("reads"),
		tnGet("a viewer reads nothing", "viewer", kbOne+"/files/download", 400).tnBut("status", kbEarly, "body.error", kbEarly),
		tnGet("no target to read", "admin", kbOne+"/files/download", 400),
		read("a file", "admin", "&path=/etc/my%20\"file\"%C3%A9(1).txt", 200).tnBefore(kbGives(KubeRun{Stdout: "hush\n"})),
		read("a member reads", "member", "&path=/a", 200),
		tnGet("a member reads elsewhere", "member", kbOne+"/files/download?namespace=side&pod=lone&container=web&path=/a", 403),
		read("no path", "admin", "", 409).tnBefore(kbGives(KubeRun{Exit: 3})),
		read("no file", "admin", "&path=/none", 404).tnBefore(kbGives(KubeRun{Exit: 4})),
		read("an empty file", "admin", "&path=/empty", 200).tnBefore(kbGives(KubeRun{})),
		read("a large file", "admin", "&path=/large", 413).tnBefore(kbGives(KubeRun{Stdout: strings.Repeat("0123456789abcdef", 20<<16) + "xy"})),
		list("turned off to list", "admin", "", 403).tnBefore(kbPodAccess("false")),
		read("turned off to read", "admin", "&path=/a", 403),
		list("the cluster is down to list", "admin", "", 502).tnBefore(tnBoth(kbPodAccess("true"), kbOn(func(k *Kube) { k.Down(true) }))),
		read("the cluster is down to read", "admin", "&path=/a", 502),
	)
}

func kbShells() []Step {
	pods := func(refs ...string) obj {
		out := list{}
		for _, ref := range refs {
			ns, pod, _ := strings.Cut(ref, "/")
			out = append(out, obj{"namespace": ns, "pod": pod})
		}
		return obj{"pods": out}
	}
	ask := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", kbOne+"/shells", body, status)
	}
	both := pods("shop/web-2-a", "shop/web-2-b", "side/lone")
	image := func(id string) func(testing.TB, *Side) {
		return kbOn(func(k *Kube) {
			for _, path := range []string{"shop/pods/web-2-a", "side/pods/lone"} {
				o := k.Get("/api/v1/namespaces/" + path)
				o["status"].(obj)["containerStatuses"].(list)[0].(obj)["imageID"] = id
				k.Put("/api/v1/namespaces/"+path, o)
			}
		})
	}
	only := func(shell string) func(testing.TB, *Side) {
		return kbRuns(func(command []string) KubeRun {
			if command[0] == shell {
				return KubeRun{}
			}
			return KubeRun{Failure: kbNoShell}
		})
	}
	denied := func(s Step) Step { return s.tnBut("status", kbNoBefore, "body", kbNoBefore) }
	return append(kbStage("nobody", "acme", "viewer", "far", "reader", "member"),
		ask("visitor", "", both, 401),
		denied(ask("no rights", "nobody", both, 200)),
		denied(ask("a viewer", "viewer", both, 200)),
		denied(ask("a grant on another cluster", "far", both, 200)),
		denied(ask("a project viewer", "reader", both, 200)),
		ask("another tenant", "acme", both, 200),
		ask("a token", "", both, 401).tnBefore(tnTokens("writes: k8s:read k8s:write")).tnWith("writes"),
		ask("a viewer asks for nothing", "viewer", obj{}, 400).tnBut("status", kbEarly, "body.error", kbEarly),
		ask("no list", "admin", obj{}, 400),
		ask("a list that is none", "admin", obj{"pods": "a"}, 400),
		tnRaw("no JSON", "admin", "POST", kbOne+"/shells", "{", 400),
		ask("something that is no pod", "admin", obj{"pods": list{nil}}, 400),
		ask("a pod that moves", "admin", pods("shop/../x"), 400),
		ask("too many", "admin", pods(strings.Split(strings.Repeat("shop/web-2-a ", 500)+"shop/web-2-a", " ")...), 400),
		ask("none", "admin", pods(), 200),
		ask("the cluster refuses the list", "admin", pods("shop/web-2-a"), 200).tnBefore(kbRefuse("GET /api/v1/namespaces/shop/pods", 403)),
		ask("the cluster refuses to run it", "admin", pods("shop/web-2-a"), 200).tnBefore(tnBoth(kbRefuse("GET /api/v1/namespaces/shop/pods", 0), kbGives(KubeRun{Refused: 403}))),
		ask("a member", "member", both, 200).tnBefore(kbGives(KubeRun{})),
		ask("known by now", "admin", both, 200),
		ask("only bash", "admin", both, 200).tnBefore(tnBoth(image("image@sha256:bash"), only("bash"))),
		ask("no shell at all", "admin", both, 200).tnBefore(tnBoth(image("image@sha256:none"), only("none"))),
		ask("pods that are gone", "admin", pods("shop/none", "none/web"), 200),
		ask("turned off", "admin", both, 200).tnBefore(kbPodAccess("false")),
		ask("no such cluster", "admin", both, 200).kbChange(func(s *Step) { s.Path = kbPath + "/none/shells" }).tnBefore(kbPodAccess("true")),
		ask("the cluster is down", "admin", both, 200).tnBefore(kbOn(func(k *Kube) { k.Down(true) })),
	)
}
