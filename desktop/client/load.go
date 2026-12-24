package client

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Sample is how busy a node or guest was at a time. Bytes are per second.
type Sample struct {
	At                     time.Time
	CPU, Memory            float64 // shares, from 0 to 1
	In, Out, Read, Written float64
}

// Curve is the load of a node, or of a guest when kind and vmid name one, over
// some hours. The last day comes from Proxmox, by the minute. Longer ones come
// from the server, by the hour.
func (c *Client) Curve(ctx context.Context, cluster, node, kind string, vmid, hours int) ([]Sample, error) {
	if hours <= 24 {
		path, frame := "/nodes/"+node, "day"
		if kind != "" {
			path += "/" + kind + "/" + strconv.Itoa(vmid)
		}
		if hours <= 1 {
			frame = "hour"
		}
		all, err := read[[]struct {
			At      int64    `json:"time"`
			CPU     *float64 `json:"cpu"`
			Mem     float64  `json:"mem"`
			Used    float64  `json:"memused"`
			Max     float64  `json:"maxmem"`
			Total   float64  `json:"memtotal"`
			In      float64  `json:"netin"`
			Out     float64  `json:"netout"`
			Read    float64  `json:"diskread"`
			Written float64  `json:"diskwrite"`
		}](ctx, c, "/api/v1/connections/"+url.PathEscape(cluster)+"/rrd?path="+url.QueryEscape(path)+"&timeframe="+frame)
		var out []Sample
		for _, v := range all {
			if v.CPU != nil { // Proxmox leaves out what it has no numbers for
				out = append(out, Sample{time.Unix(v.At, 0), *v.CPU, share(v.Mem+v.Used, v.Max+v.Total), v.In, v.Out, v.Read, v.Written})
			}
		}
		return out, err
	}
	what, id := "node", node
	if kind != "" {
		what, id = "guest", strconv.Itoa(vmid)
	}
	all, err := read[[]struct {
		At      time.Time `json:"at"`
		CPU     float64   `json:"cpu"`
		Memory  float64   `json:"memory"`
		Size    float64   `json:"memorySize"`
		In      float64   `json:"netIn"`
		Out     float64   `json:"netOut"`
		Read    float64   `json:"diskRead"`
		Written float64   `json:"diskWritten"`
	}](ctx, c, "/api/v1/load/history?"+url.Values{"connection": {cluster}, "kind": {what}, "id": {id}, "hours": {strconv.Itoa(hours)}}.Encode())
	out := make([]Sample, len(all))
	for i, v := range all {
		out[i] = Sample{v.At, v.CPU, share(v.Memory, v.Size), v.In / 3600, v.Out / 3600, v.Read / 3600, v.Written / 3600}
	}
	return out, err
}

func share(part, whole float64) float64 {
	if whole <= 0 {
		return 0
	}
	return part / whole
}

// Busy is how much a guest used over some time.
type Busy struct {
	Cluster string  `json:"connection"`
	Named   string  `json:"cluster"` // the name of the cluster
	VMID    string  `json:"vmid"`
	Name    string  `json:"name"`
	Kind    string  `json:"type"`
	Node    string  `json:"node"`
	Cores   float64 `json:"cores"`
	Used    float64 `json:"used"` // cores, on average
	Peak    float64 `json:"peak"` // share of its cores
	Memory  float64 `json:"memory"`
	Size    float64 `json:"memorySize"`
	Network float64 `json:"network"`
	Disk    float64 `json:"disk"`
}

// Busiest lists the guests that used most of "cpu", "memory", "network" or
// "disk".
func (c *Client) Busiest(ctx context.Context, by string, hours int) ([]Busy, error) {
	return read[[]Busy](ctx, c, "/api/v1/load/top?limit=100&by="+strings.ToLower(by)+"&hours="+strconv.Itoa(hours))
}
