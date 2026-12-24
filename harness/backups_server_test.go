package harness

import (
	"fmt"
	"strings"
)

func init() {
	for i, some := range bkThirds(bkReads) {
		scenarios[fmt.Sprintf("backup-server-reads-%d", i+1)] = bkReadSteps(some)
		scenarios[fmt.Sprintf("backup-server-odd-%d", i+1)] = bkOddSteps(some)
	}
	scenarios["backup-server-asks"] = bkAsks()
	scenarios["backup-server-changes"] = bkChanges()
}

const bkUPID = "UPID:pbs:000002A1:0000061C:00000000:693F4F80:backup:main\\x3avm-100:root@pam:"

// bkReads are the routes that pass on one read of the whole server.
var bkReads = []string{
	"/access/acl", "/access/roles", "/access/users", "/certificates", "/disks", "/disks/directory", "/disks/zfs", "/info", "/notes",
	"/notifications/endpoints", "/notifications/matchers", "/notifications/targets", "/remotes", "/repositories", "/s3-endpoints", "/services", "/subscription", "/syslog",
	"/tape/changers", "/tape/drives", "/tape/jobs", "/tape/media", "/tape/media-pools", "/tasks", "/tasks/UPID%3Apbs%3Ax/log", "/traffic-control", "/updates",
	"/updates/changelog?name=proxmox-backup-server&version=4.1.3",
}

func bkThirds(all []string) [][]string {
	n := (len(all) + 2) / 3
	return [][]string{all[:n], all[n : 2*n], all[2*n:]}
}

func bkReadSteps(paths []string) []Step {
	steps := bkStage("nobody", "elsewhere", "acme")
	for _, p := range paths {
		steps = cnJoin(steps, tnGet("GET "+p, "admin", bkPBS+p, 200), bkRefused("GET", bkPBS+p, nil), Step{Name: "GET " + p + " as a tenant with a namespace", As: "acme", Method: "GET", Path: bkPBS + p})
	}
	return steps
}

func bkOddSteps(paths []string) []Step {
	steps := bkStage()
	steps[len(steps)-1].Before = tnBoth(steps[len(steps)-1].Before, bkOddServers("403", "404", "501", "null", "object"))
	for _, p := range paths {
		if p == "/info" {
			continue // it asks the server nothing
		}
		for _, server := range []string{"c-403", "c-404", "c-501", "c-null", "c-object"} {
			steps = append(steps, Step{Name: "GET " + p + " of " + server, As: "admin", Method: "GET", Path: "/api/v1/pbs/" + server + p})
		}
	}
	return steps
}

func bkAsks() []Step {
	get := func(name, path string, status int) Step { return tnGet(name, "admin", bkPBS+path, status) }
	const changelog = "/updates/changelog"
	log := "/tasks/" + strings.NewReplacer(":", "%3A", `\`, "%5C").Replace(bkUPID) + "/log"
	return cnJoin(bkStage(),
		get("tasks that ended too", "/tasks?running=0&limit=3&start=1", 200),
		get("tasks that failed", "/tasks?running=0&errors=1&userfilter=root&typefilter=verif&since=1765670400&until=1965670400", 200),
		get("tasks with odd numbers", "/tasks?running=&limit=9999&start=-4", 200),
		get("tasks with words for numbers", "/tasks?running=2&limit=many&start=few&errors=yes", 200),
		get("tasks with numbers that begin well", "/tasks?limit=12abc&start=1e3", 200),
		get("the log of a task", log+"?limit=2&start=1", 200),
		get("the log of a task with odd numbers", log+"?limit=0&start=-1", 200),
		get("the log of an unknown task", "/tasks/UPID%3Anope/log", 200),
		get("the journal of a service", "/syslog?service=%20SSHD%20&lastentries=9999&since=1765670400&until=1765670500", 200),
		get("the journal with odd numbers", "/syslog?lastentries=x&since=x&until=5y", 200),
		get("a changelog without a name", changelog+"?version=1", 400),
		get("a changelog without a version", changelog+"?name=x&version=%20", 400),
		get("a changelog with odd names", changelog+"?name=%20a%20b%26c&version=1%2B2", 200),
		tnGet("a server that is not there", "admin", "/api/v1/pbs/nope/services", 500),
		tnGet("a server that is not there, for tapes", "admin", "/api/v1/pbs/nope/tape/jobs", 200),
		tnGet("a connection of another type", "admin", "/api/v1/pbs/{{conn}}/services", 500).tnBut("body.error", "Node says of which type the connection is not. Go says less."),
		get("services while the server is down", "/services", 500).tnBefore(cnBreakPBS(Down)).tnBut("backup server", tnRepeated),
		get("disks while the server is down", "/disks", 500),
		get("tapes while the server is down", "/tape/drives", 500),
		get("endpoints while the server is down", "/notifications/endpoints", 200),
		get("services while the token is refused", "/services", 500).tnBefore(cnBreakPBS(Unauthorized)),
		tnLost("the database is lost", "admin", bkPBS+"/services").tnBefore(cnBreakPBS(Healthy)).tnBut("body.error", tnHidden),
	)
}

func bkChanges() []Step {
	send := func(name, method, path string, body any, status int) Step {
		return tnSend(name, "admin", method, bkPBS+path, body, status)
	}
	const repos, refresh, service = "/repositories", "/updates/refresh", "/services/proxmox-backup/start"
	toggle := obj{"op": "toggle", "path": "/etc/apt/sources.list", "index": 0, "enabled": false}
	steps := bkStage("nobody", "elsewhere", "acme")
	last := len(steps) - 1
	steps[last].Before = tnBoth(steps[last].Before, bkOddServers("403"))
	return cnJoin(steps,
		bkRefused("PUT", bkPBS+"/notes", obj{"notes": "x"}),
		tnSend("write notes as a tenant with a namespace", "acme", "PUT", bkPBS+"/notes", obj{"notes": "x"}, 500),
		send("write notes", "PUT", "/notes", obj{"notes": "a\nb <c> é"}, 200),
		send("empty the notes", "PUT", "/notes", obj{"notes": ""}, 200),
		send("write a number as notes", "PUT", "/notes", obj{"notes": 5}, 400),
		tnRaw("write notes with broken JSON", "admin", "PUT", bkPBS+"/notes", "{", 400),
		tnRaw("write notes with null", "admin", "PUT", bkPBS+"/notes", "null", 400),
		tnSend("write notes the token may not write", "admin", "PUT", "/api/v1/pbs/c-403/notes", obj{"notes": "x"}, 403),
		tnSend("write notes on an unknown server", "admin", "PUT", "/api/v1/pbs/nope/notes", obj{"notes": "x"}, 500),

		bkRefused("POST", bkPBS+repos, toggle),
		tnSend("change a repository as a tenant with a namespace", "acme", "POST", bkPBS+repos, toggle, 500),
		send("turn a repository off", "POST", repos, toggle, 200),
		send("turn a repository on with a digest", "POST", repos, obj{"op": "toggle", "path": "/x", "index": 2, "enabled": true, "digest": "0123", "more": 1}, 200),
		send("change a repository without a path", "POST", repos, obj{"op": "toggle", "path": ""}, 400),
		send("change a repository with a wrong number", "POST", repos, obj{"op": "toggle", "path": "/x", "index": -1}, 400),
		send("change a repository with a word for the switch", "POST", repos, obj{"op": "toggle", "path": "/x", "index": 1, "enabled": 1}, 400),
		send("add a repository", "POST", repos, obj{"op": "add", "handle": "no-subscription", "digest": ""}, 200),
		send("add a repository with a digest", "POST", repos, obj{"op": "add", "handle": "test", "digest": "89ab"}, 200),
		send("add a repository without a name", "POST", repos, obj{"op": "add"}, 400),
		send("do something else to a repository", "POST", repos, obj{"op": "remove"}, 400),
		tnRaw("change a repository with broken JSON", "admin", "POST", bkPBS+repos, "{", 400),
		tnSend("change a repository the token may not change", "admin", "POST", "/api/v1/pbs/c-403/repositories", toggle, 500),

		bkRefused("POST", bkPBS+refresh, nil),
		tnSend("refresh as a tenant with a namespace", "acme", "POST", bkPBS+refresh, nil, 500),
		send("refresh the packages", "POST", refresh, nil, 200),
		tnSend("refresh the token may not start", "admin", "POST", "/api/v1/pbs/c-403/updates/refresh", nil, 500),

		bkRefused("POST", bkPBS+service, nil),
		tnSend("start a service as a tenant with a namespace", "acme", "POST", bkPBS+service, nil, 500),
		send("start a service", "POST", service, nil, 200),
		send("do something else to a service", "POST", "/services/proxmox-backup/kill", nil, 400),
		send("start a service without a name", "POST", "/services/%20/start", nil, 400),
		send("start a service with an odd name", "POST", "/services/a%2Fb/start", nil, 500).tnBut("status", bkFormOnly, "body", bkFormOnly, "backup server", bkFormOnly, "database.audit_logs.added.0", bkFormOnly),
		send("start an unknown service", "POST", "/services/nope/start", nil, 500),
	)
}
