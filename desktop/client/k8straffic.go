package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

// Talker is a workload, or something outside of the cluster.
type Talker struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // workload, pod, world or identity
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	System    bool   `json:"system"` // part of the cluster itself
}

// Talk is what one says to another.
type Talk struct {
	ID      string `json:"id"`
	Source  string `json:"source"`
	Target  string `json:"target"`
	Kind    string `json:"kind"` // allowed, unprotected, blocked or unknown
	Flows   int    `json:"flows"`
	Dropped int    `json:"dropped"`
	Ports   []struct {
		Protocol string `json:"protocol"`
		Port     int    `json:"port"`
	} `json:"ports"`
	Reasons []struct {
		Reason string `json:"reason"`
		Count  int    `json:"count"`
	} `json:"dropReasons"`
	DeniedBy []string `json:"deniedBy"`
	Remotes  []string `json:"remotes"`
	Services []string `json:"services"`
	Mesh     *struct {
		Requests    float64  `json:"requests"`
		Errors      float64  `json:"errors"`
		TLS         float64  `json:"mtls"`
		Connections float64  `json:"connections"`
		P95         *float64 `json:"p95Ms"`
	} `json:"mesh"`
}

// Traffic is who talks to whom in a cluster.
type Traffic struct {
	Sources  []string `json:"sources"` // hubble and istio
	Failed   []string `json:"failed"`
	Since    int64    `json:"since"` // of Hubble, in milliseconds
	Until    int64    `json:"until"`
	Talkers  []Talker `json:"nodes"`
	Talks    []Talk   `json:"edges"`
	Cut      bool     `json:"truncated"`
	Coverage bool     `json:"coverage"` // the network rules could be read
}

var trafficWords = map[string]string{
	"not_found":       "Nothing in this cluster sees its traffic. That takes Cilium with Hubble Relay, or Istio with Prometheus.",
	"relay":           "Hubble Relay did not answer.",
	"prometheus":      "Prometheus did not give the numbers of Istio.",
	"forbidden":       "The account of ProxCenter in the cluster may not read this.",
	"no_selector":     "The pods of this workload cannot be named in a rule. Write the rule by hand.",
	"system_workload": "Every pod needs this workload, so no rule is suggested for it.",
	"foreign_policy":  "There is a rule of that name that was not made here. It stays as it is.",
	"unreachable":     "The cluster did not answer.",
}

// reworded puts the code of an answer into other words, where there are some.
func reworded(err error, words map[string]string) error {
	var no *Error
	if !errors.As(err, &no) {
		return err
	}
	var body struct{ Error string }
	_ = json.Unmarshal(no.Body, &body)
	if text := words[body.Error]; text != "" {
		no.Message = text
	}
	return err
}

// Traffic reads who talks to whom, in one namespace or everywhere. window is how
// far back Istio counts: 15m, 1h or 24h.
func (c *Client) Traffic(ctx context.Context, cluster, namespace, window string) (Traffic, error) {
	v, err := kubeGet[Traffic](ctx, c, asking(under(cluster, "/traffic"), "namespace", namespace, "window", window))
	return v, reworded(err, trafficWords)
}

// Let is someone a suggested rule lets in.
type Let struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Namespace string   `json:"namespace"`
	Ports     []string `json:"ports"` // none for all
	Reason    string   `json:"reason"`
}

// Suggestion is a rule that lets in who reached a workload until now.
type Suggestion struct {
	Namespace string `json:"namespace"`
	Workload  string `json:"workload"`
	Name      string `json:"name"`
	Allowed   []Let  `json:"allowed"`
	Excluded  []Let  `json:"excluded"`
	Skipped   []Let  `json:"skipped"` // a rule cannot name them
	Since     int64  `json:"since"`
	Until     int64  `json:"until"`
	Window    string `json:"window"`
}

const missedTarget = "Nobody was seen to reach this workload."

// Suggest works out the rule of a workload from the traffic of a day.
func (c *Client) Suggest(ctx context.Context, cluster, namespace, workload string) (Suggestion, error) {
	q := url.Values{"namespace": {namespace}, "workload": {workload}}
	v, err := kubeGet[Suggestion](ctx, c, under(cluster, "/traffic/policy")+"?"+q.Encode())
	return v, reworded(reworded(err, trafficWords), map[string]string{"not_found": missedTarget})
}

// Protect writes that rule, without some of those it would let in. The server
// works it out once more. replaced says that it had one already.
func (c *Client) Protect(ctx context.Context, cluster, namespace, workload string, without []string) (replaced bool, err error) {
	v, err := kube[struct{ Replaced bool }](ctx, c, http.MethodPost, under(cluster, "/traffic/policy"), map[string]any{"namespace": namespace, "workload": workload, "exclude": append([]string{}, without...)})
	return v.Replaced, reworded(reworded(err, trafficWords), map[string]string{"not_found": missedTarget})
}
