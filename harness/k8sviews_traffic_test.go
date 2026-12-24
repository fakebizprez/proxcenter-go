package harness

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func init() {
	kvAdd(map[string][]Step{"k8sviews-traffic": kvTraffic(), "k8sviews-traffic-policy": kvTrafficPolicy()})
}

// kvRelay is the port of Hubble Relay in a pod, as the API server's port-forward
// carries it.
type kvRelay struct {
	ws   *websocket.Conn
	ctx  context.Context
	rest []byte
}

func (c *kvRelay) Read(p []byte) (int, error) {
	for len(c.rest) == 0 {
		_, b, err := c.ws.Read(c.ctx)
		if err != nil {
			return 0, io.EOF
		}
		if len(b) > 0 && b[0] == 0 {
			c.rest = b[1:]
		}
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

func (c *kvRelay) Write(p []byte) (int, error) {
	return len(p), c.ws.Write(c.ctx, websocket.MessageBinary, append([]byte{0}, p...))
}

func (c *kvRelay) Close() error                     { return c.ws.CloseNow() }
func (c *kvRelay) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *kvRelay) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *kvRelay) SetDeadline(time.Time) error      { return nil }
func (c *kvRelay) SetReadDeadline(time.Time) error  { return nil }
func (c *kvRelay) SetWriteDeadline(time.Time) error { return nil }

// kvOnce is a listener with one connection.
type kvOnce struct {
	conn chan net.Conn
	done <-chan struct{}
}

func (l kvOnce) Accept() (net.Conn, error) {
	select {
	case c := <-l.conn:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (kvOnce) Close() error   { return nil }
func (kvOnce) Addr() net.Addr { return &net.TCPAddr{} }

// kvForward accepts a port-forward and lets h answer the HTTP/2 inside it.
func kvForward(w http.ResponseWriter, r *http.Request, h http.Handler) {
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"v4.channel.k8s.io"}, InsecureSkipVerify: true})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for channel := range byte(2) { // each channel begins with the port
		if err := ws.Write(ctx, websocket.MessageBinary, []byte{channel, 4245 & 0xff, 4245 >> 8}); err != nil {
			return
		}
	}
	l := kvOnce{make(chan net.Conn, 1), ctx.Done()}
	l.conn <- &kvRelay{ws: ws, ctx: ctx}
	plain := new(http.Protocols)
	plain.SetUnencryptedHTTP2(true)
	server := &http.Server{Protocols: plain, Handler: h, ConnState: func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			cancel()
		}
	}}
	_ = server.Serve(l)
	_ = server.Close()
}

// These write protocol buffers.
func kvN(no, v uint64) []byte {
	return binary.AppendUvarint(binary.AppendUvarint(nil, no<<3), v)
}

func kvM(no uint64, parts ...[]byte) []byte {
	all := slices.Concat(parts...)
	return append(binary.AppendUvarint(binary.AppendUvarint(nil, no<<3|2), uint64(len(all))), all...)
}

func kvT(no uint64, s string) []byte { return kvM(no, []byte(s)) }

// kvWanted is the only request the relay takes.
func kvWanted(namespace string) string {
	parts := [][]byte{kvN(1, 5000)}
	if namespace != "" {
		parts = append(parts, kvM(6, kvT(2, namespace+"/")), kvM(6, kvT(4, namespace+"/")))
	}
	var mask [][]byte
	for _, f := range strings.Fields("time verdict drop_reason drop_reason_desc IP l4 source destination node_name source_names destination_names l7 is_reply source_service destination_service egress_denied_by ingress_denied_by") {
		mask = append(mask, kvT(1, f))
	}
	return string(slices.Concat(append(parts, kvM(10, mask...))...))
}

const (
	kvForwarded = 1
	kvDropped   = 2
)

// kvFlow is an answer of Hubble with a flow. The second is its place in time.
func kvFlow(second, verdict uint64, parts ...[]byte) []byte {
	head := []([]byte){kvM(1, kvN(1, 1767323045+second), kvN(2, 250_000_000)), kvN(2, verdict), kvT(11, "worker-1")}
	return kvM(1, append(head, parts...)...)
}

// kvEnd is one side of a flow: 8 is who sends, 9 who receives.
func kvEnd(no uint64, ns, pod, kind, workload string, labels ...string) []byte {
	parts := [][]byte{kvN(1, 77), kvT(3, ns), kvT(5, pod)}
	for _, l := range labels {
		parts = append(parts, kvT(4, l))
	}
	if workload != "" {
		parts = append(parts, kvM(6, kvT(1, workload), kvT(2, kind)))
	}
	return kvM(no, parts...)
}

func kvWeb(no uint64) []byte {
	return kvEnd(no, "shop", "web-2-a", "Deployment", "web", "k8s:app=web", "k8s:io.kubernetes.pod.namespace=shop")
}

func kvDB(no uint64) []byte { return kvEnd(no, "shop", "db-0", "StatefulSet", "db", "k8s:app=db") }

func kvPort(kind, port uint64) []byte { return kvM(6, kvM(kind, kvN(1, 40000), kvN(2, port))) }

func kvIP(from, to string) []byte { return kvM(5, kvT(1, from), kvT(2, to)) }

func kvFlows() [][]byte {
	reply := func(v uint64) []byte { return kvM(26, kvN(1, v)) }
	return [][]byte{
		kvFlow(10, kvForwarded, kvWeb(8), kvDB(9), kvPort(1, 5432), kvIP("10.42.0.5", "10.42.0.6"), kvM(21, kvT(1, "db"), kvT(2, "shop")), reply(0)),
		kvFlow(12, kvForwarded, kvWeb(8), kvDB(9), kvPort(1, 5432), kvM(21, kvT(1, "alone"))),
		kvFlow(11, kvForwarded, kvDB(8), kvWeb(9), kvPort(1, 40000), reply(1)),
		kvFlow(5, kvDropped, kvWeb(8), kvDB(9), kvPort(1, 9999), kvN(3, 133), kvN(25, 181), kvM(21005, kvT(1, "deny"), kvT(2, "shop")), kvM(21004, kvT(1, "all"))),
		kvFlow(6, kvDropped, kvWeb(8), kvDB(9), kvPort(1, 9999), kvN(3, 133)),
		kvFlow(7, kvDropped, kvWeb(8), kvDB(9), kvPort(1, 9998), kvN(3, 159)),
		// The world, by its name and by its address, there and back.
		kvFlow(20, kvForwarded, kvWeb(8), kvEnd(9, "", "", "", "", "reserved:world"), kvPort(1, 443), kvIP("10.42.0.5", "192.0.2.7"), kvT(14, "api.example.test"), kvT(14, "second.example.test")),
		kvFlow(21, kvForwarded, kvEnd(8, "", "", "", "", "reserved:world-ipv4", "cidr:192.0.2.0/24"), kvWeb(9), kvPort(1, 8080), kvIP("192.0.2.9", "10.42.0.5"), kvM(15, kvN(2, 1234567), kvM(101, kvN(1, 200), kvT(2, "GET")))),
		kvFlow(22, kvForwarded, kvEnd(8, "", "", "", "", "reserved:world-ipv6"), kvWeb(9), kvPort(1, 8080), kvIP("2001:db8::9", "10.42.0.5"), kvM(15, kvM(101, kvN(1, 503)))),
		kvFlow(23, kvForwarded, kvEnd(8, "", "", "", "", "reserved:host"), kvWeb(9), kvPort(1, 8080)),
		kvFlow(24, kvForwarded, kvEnd(8, "side", "lone", "", ""), kvWeb(9), kvPort(1, 8080)),
		kvFlow(25, kvForwarded, kvEnd(8, "side", "ping-1", "Deployment", "ping"), kvWeb(9), kvPort(3, 8)),
		kvFlow(26, kvForwarded, kvEnd(8, "kube-system", "traefik-1", "Deployment", "traefik", "k8s:app.kubernetes.io/name=traefik"), kvWeb(9), kvPort(1, 8080)),
		kvFlow(27, kvForwarded, kvWeb(8), kvEnd(9, "kube-system", "dns-1", "DaemonSet", "proxy"), kvPort(2, 53)),
		kvFlow(28, kvForwarded, kvEnd(8, "side", "a", "Deployment", "a"), kvEnd(9, "side", "b", "Deployment", "b"), kvPort(5, 7)),
		kvFlow(29, kvDropped, kvEnd(8, "side", "a", "Deployment", "a"), kvWeb(9), kvPort(1, 8080), kvN(3, 133)),
		// What belongs to nobody.
		kvFlow(30, kvForwarded, kvEnd(8, "", "", "", "", "reserved:unknown"), kvWeb(9)),
		kvFlow(31, kvForwarded, kvEnd(8, "", "", "", "", "reserved:world"), kvEnd(9, "", "", "", "", "reserved:world")),
		kvM(3, kvN(1, 1), kvN(2, 42)),                  // events that were lost
		kvM(2, kvT(1, "worker-1")),                     // the state of a node
		kvFlow(1, 77, kvWeb(8), kvWeb(9), kvN(300, 5)), // a verdict and a field that nobody knows
	}
}

// kvHubble answers a call to Hubble Relay. says is a status of gRPC.
func kvHubble(says string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h := w.Header()
		h.Set("Content-Type", "application/grpc")
		right := r.URL.Path == "/observer.Observer/GetFlows" && r.Header.Get("Content-Type") == "application/grpc" && r.Header.Get("Te") == "trailers" && len(body) > 5
		if says != "" || !right || !slices.ContainsFunc([]string{"", "shop", "side", "kube-system", "default"}, func(ns string) bool { return string(body[5:]) == kvWanted(ns) }) {
			if says == "" {
				says = "3"
			}
			h.Set("Grpc-Status", says)
			h.Set("Grpc-Message", "no flows")
			return
		}
		h.Set("Trailer", "Grpc-Status")
		for _, f := range kvFlows() {
			_, _ = w.Write(append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(f))), f...))
		}
		h.Set("Grpc-Status", "0")
	})
}

// kvMesh answers as Prometheus does for the metrics of Istio.
func kvMesh(w http.ResponseWriter, query string) {
	row := func(reporter, from, to, service, value string, more obj) obj {
		of := func(at string) (string, string) { ns, name, _ := strings.Cut(at, "/"); return ns, name }
		fromNS, fromName := of(from)
		toNS, toName := of(to)
		return obj{"metric": kvMerge(obj{"reporter": reporter, "source_workload_namespace": fromNS, "source_workload": fromName, "destination_workload_namespace": toNS, "destination_workload": toName, "destination_service": service}, more), "value": list{1, value}}
	}
	http1 := func(code, policy string) obj {
		return obj{"request_protocol": "http", "response_code": code, "connection_security_policy": policy}
	}
	const none = "unknown/unknown"
	rows := list{}
	switch {
	case strings.HasPrefix(query, "sum by (reporter") && strings.Contains(query, "istio_requests_total["):
		rows = list{
			row("destination", "shop/web", "shop/db", "db.shop.svc", "10.4", http1("200", "mutual_tls")), row("destination", "shop/web", "shop/db", "db.shop.svc", "2.2", http1("503", "none")),
			row("source", "shop/web", "shop/db", "db.shop.svc", "99", http1("200", "unknown")),
			row("source", "shop/web", none, "pay.example.test", "3", obj{"request_protocol": "grpc", "response_code": "200", "grpc_response_status": "14"}),
			row("destination", none, "shop/web", "web.shop.svc", "7", http1("200", "none")),
			row("source", "shop/web", none, "unknown", "5", http1("0", "unknown")),
			row("destination", "side/meshed", "shop/web", "web.shop.svc", "4", obj{"response_code": "200", "connection_security_policy": "mutual_tls"}),
			row("destination", "side/quiet", "shop/web", "web.shop.svc", "0", http1("200", "none")),
			row("destination", "shop/other", "side/meshed", "", "NaN", http1("200", "none")),
		}
	case strings.HasPrefix(query, "sum by (reporter") && strings.Contains(query, "istio_tcp_connections_opened_total["):
		rows = list{row("destination", "shop/web", "shop/db", "db.shop.svc", "3", obj{"connection_security_policy": "mutual_tls"}), row("destination", "shop/other", "side/meshed", "", "6", nil)}
	case strings.HasPrefix(query, "histogram_quantile(0.95"):
		rows = list{row("", "shop/web", "shop/db", "db.shop.svc", "12.345", nil), row("", "side/meshed", "shop/web", "web.shop.svc", "NaN", nil), row("", "x/x", "y/y", "z", "1", nil)}
	}
	kubeAnswer(w, 200, obj{"status": "success", "data": obj{"resultType": "vector", "result": rows}})
}

// kvSeen gives the cluster Hubble, whose answer has a status, and Istio with a
// Prometheus that has a status too.
func kvSeen(hubble string, prometheus int) func(testing.TB, *Side) {
	return kbOn(func(k *Kube) {
		k.Answer(func(w http.ResponseWriter, r *http.Request) bool {
			switch {
			case strings.HasSuffix(r.URL.Path, "/portforward"):
				kvForward(w, r, kvHubble(hubble))
			case strings.HasPrefix(r.URL.Path, kvProm) && prometheus != 200:
				kubeStatus(w, KubeNo{prometheus, "x", "no"})
			case strings.HasPrefix(r.URL.Path, kvProm):
				kvMesh(w, r.URL.Query().Get("query"))
			default:
				return false
			}
			return true
		})
	})
}

func kvTalking(k *Kube) {
	kvNetworkObjects(k)
	k.Serve("/apis/networking.istio.io/v1")
	k.Drop("/api/v1/namespaces/shop/services/fake")
	relay := obj{"k8s-app": "hubble-relay"}
	kvService(k, "kube-system", "hubble-relay", relay, obj{"port": 80})
	pod := func(name string, more, status obj) {
		k.Put("/api/v1/namespaces/kube-system/pods/"+name, obj{"metadata": kvMerge(obj{"labels": relay}, more), "status": status})
	}
	ready := func(is string) list { return list{obj{"type": "Ready", "status": is}} }
	pod("hubble-relay-a", nil, obj{"phase": "Running", "conditions": ready("False")})
	pod("hubble-relay-b", obj{"deletionTimestamp": kubeTime}, obj{"phase": "Running", "conditions": ready("True")})
	pod("hubble-relay-c", nil, obj{"phase": "Running", "conditions": ready("True")})
	kvService(k, "monitoring", "prometheus", obj{"app.kubernetes.io/name": "prometheus"}, obj{"name": "web", "port": 9090})
	k.Put("/apis/apps/v1/namespaces/side/deployments/meshed", obj{"spec": obj{"selector": obj{"matchLabels": obj{"app": "meshed"}}, "template": obj{"metadata": obj{"labels": obj{"app": "meshed", "team": "side"}}}}})
}

func kvTraffic() []Step {
	const at = kbOne + "/traffic"
	steps := append(kbStage(kvUsers...), kvRefused("traffic", at, 403)...)
	steps[len(steps)-1].Before = tnBoth(tnTokens("reads: k8s:read", "writes: k8s:write", "else: vms:read"), tnBoth(kbOn(kvTalking), kvSeen("", 200)))
	steps = append(steps, kvTokens("traffic", at)...)
	return append(steps,
		tnGet("traffic", "viewer", at, 200),
		tnGet("traffic of a namespace", "viewer", at+"?namespace=shop&window=1h", 200),
		tnGet("traffic of a namespace that cannot be one", "viewer", at+"?namespace=a/b", 400),
		tnGet("traffic of another time", "viewer", at+"?window=2h", 400),
		tnGet("traffic of an unknown cluster", "admin", kbPath+"/none/traffic", 404),
		tnGet("Hubble does not answer", "viewer", at+"?namespace=side", 200).tnBefore(kvSeen("14", 200)),
		tnGet("Istio does not answer", "viewer", at+"?window=1h", 200).tnBefore(kvSeen("", 503)),
		tnGet("neither answers", "viewer", at+"?namespace=default", 502).tnBefore(kvSeen("14", 503)),
		tnGet("the cluster forwards no port", "viewer", at+"?window=24h", 403).tnBefore(kbRefuse("GET /api/v1/namespaces/kube-system/pods/hubble-relay-c/portforward", 403)),
		tnGet("no pod of the relay is ready", "viewer", at+"?window=24h", 502).tnBefore(tnBoth(kvClear("GET /api/v1/namespaces/kube-system/pods/hubble-relay-c/portforward"), kbOn(func(k *Kube) { k.Drop("/api/v1/namespaces/kube-system/pods/hubble-relay-c") }))),
		kbImport("import it again", "second", "again"),
		tnGet("traffic without the policies", "admin", kbPath+"/{{second}}/traffic", 200).tnBefore(tnBoth(kvSeen("", 200), kbOn(func(k *Kube) {
			k.Drop("/api/v1/namespaces/monitoring/services/prometheus")
			k.Put("/api/v1/namespaces/kube-system/pods/hubble-relay-c", obj{"metadata": obj{"labels": obj{"k8s-app": "hubble-relay"}}, "status": obj{"phase": "Running", "conditions": list{obj{"type": "Ready", "status": "True"}}}})
			k.Refuse("GET /apis/networking.k8s.io/v1/networkpolicies", KubeNo{403, "Forbidden", "no"})
		}))),
		kbImport("import it a third time", "third", "third"),
		tnGet("traffic without anything to see it", "admin", kbPath+"/{{third}}/traffic", 404).tnBefore(kbOn(func(k *Kube) { k.Drop("/api/v1/namespaces/kube-system/services/hubble-relay") })),
		tnGet("traffic of a cluster that is down", "admin", kbPath+"/{{second}}/traffic?namespace=shop", 502).tnBefore(kvDown(true)),
	)
}

func kvTrafficPolicy() []Step {
	const at = kbOne + "/traffic/policy"
	of := func(ns, name string) string { return at + "?namespace=" + ns + "&workload=" + name }
	post := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", at, body, status) }
	remove := func(name, as, ns, policy string, status int) Step {
		return tnSend(name, as, "DELETE", at+"?namespace="+ns+"&name="+policy, nil, status)
	}
	web := obj{"namespace": "shop", "workload": "web"}
	const db = kvNetPath + "shop/networkpolicies/pxc-db-ingress"
	steps := append(kbStage(kvUsers...), kvRefused("suggestion", of("shop", "web"), 403)...)
	steps[len(steps)-1].Before = tnBoth(tnTokens("reads: k8s:read", "writes: k8s:write", "else: vms:read"), tnBoth(kbOn(kvTalking), kvSeen("", 200)))
	steps = append(steps, kvTokens("suggestion", of("shop", "web"))...)
	return append(steps,
		tnGet("suggestion", "viewer", of("shop", "web"), 200),
		tnGet("suggestion without some", "viewer", of("shop", "web")+"&exclude=w:kube-system/Deployment/traefik&exclude=world", 200),
		tnGet("suggestion for a StatefulSet", "viewer", of("shop", "db"), 200),
		tnGet("suggestion for a part of the cluster", "viewer", of("kube-system", "proxy"), 422),
		tnGet("suggestion for a workload nobody saw", "viewer", of("shop", "none"), 404),
		tnGet("suggestion for a workload without a simple selector", "viewer", of("shop", "other"), 422),
		tnGet("suggestion for no workload", "viewer", at+"?namespace=shop", 400),
		tnGet("suggestion without nothing", "viewer", of("shop", "web")+"&exclude=", 400),
		tnGet("suggestion of an unknown cluster", "admin", kbPath+"/none/traffic/policy?namespace=shop&workload=web", 404),
		post("apply: visitor", "", web, 401),
		post("apply: who only looks", "viewer", web, 403),
		post("apply: a member of a project", "member", web, 403),
		post("apply: another tenant", "acme", web, 404),
		post("apply: a grant on another cluster", "far", web, 403),
		post("apply: a token that writes", "", web, 200).tnWith("writes"),
		post("apply: a token that reads", "", web, 403).tnWith("reads"),
		post("apply again, without some", "admin", kvMerge(web, obj{"exclude": list{"world"}}), 200),
		post("apply without a list", "admin", kvMerge(web, obj{"exclude": "world"}), 400),
		post("apply for no workload", "admin", obj{"namespace": "shop"}, 400),
		tnRaw("apply no JSON", "admin", "POST", at, "{", 400),
		post("apply for a workload nobody saw", "admin", obj{"namespace": "shop", "workload": "none"}, 404),
		post("apply over a policy of others", "admin", obj{"namespace": "shop", "workload": "db"}, 409).tnBefore(kbOn(func(k *Kube) { k.Put(db, obj{"spec": obj{"podSelector": obj{}}}) })),
		post("the cluster refuses the policy", "admin", obj{"namespace": "shop", "workload": "db"}, 403).tnBefore(kbRefuse("POST "+kvNetPath+"shop/networkpolicies", 403)),
		remove("remove: visitor", "", "shop", "pxc-web-ingress", 401),
		remove("remove: who only looks", "viewer", "shop", "pxc-web-ingress", 403),
		remove("remove: a member of a project", "member", "shop", "pxc-web-ingress", 403),
		remove("remove: another tenant", "acme", "shop", "pxc-web-ingress", 404),
		remove("remove: a token that reads", "", "shop", "pxc-web-ingress", 403).tnWith("reads"),
		remove("remove", "admin", "shop", "pxc-web-ingress", 200),
		remove("remove it again", "admin", "shop", "pxc-web-ingress", 404),
		remove("remove a policy of others", "admin", "shop", "pxc-db-ingress", 409),
		remove("remove no policy", "admin", "shop", "", 400),
		remove("remove in no namespace", "admin", "a.b", "x", 400),
		tnSend("remove from an unknown cluster", "admin", "DELETE", kbPath+"/none/traffic/policy?namespace=shop&name=x", nil, 404),
		post("the cluster is down", "admin", web, 502).tnBefore(kvDown(true)),
	)
}
