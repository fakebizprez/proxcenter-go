package hypervisors

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// An export of a machine lets the node of the target download its disks. The
// host keeps the machine as it is until the export ends, which vSphere calls a
// lease, and gives it up when nobody shows progress for some minutes.

// ExportFile is a file of an export. Size is 0 when the host does not know it.
type ExportFile struct {
	Key, Target, URL string
	Size             int64
	Disk             bool
}

// Export asks for an export of a machine that is off, or of a snapshot when one
// is given, and returns its lease.
func (v *VSphere) Export(ctx context.Context, vm, snapshot string) (string, error) {
	method, kind, id := "ExportVm", "VirtualMachine", vm
	if snapshot != "" {
		method, kind, id = "ExportSnapshot", "VirtualMachineSnapshot", snapshot
	}
	text, err := v.call(ctx, soapTimeout, fmt.Sprintf(`<urn:%[1]s><urn:_this type="%[2]s">%[3]s</urn:_this></urn:%[1]s>`, method, kind, escape(id)))
	if err != nil {
		return "", err
	}
	if why := fault(text); why != "" {
		return "", failed("%s failed: %s", method, why)
	}
	lease := first(`<returnval type="HttpNfcLease">([^<]+)</returnval>`, text)
	if lease == "" {
		return "", failed("%s did not return an NFC lease", method)
	}
	return lease, nil
}

// ExportFiles waits until an export is ready and returns its files.
func (v *VSphere) ExportFiles(ctx context.Context, lease string) ([]ExportFile, error) {
	for range 30 {
		if err := pause(ctx, leaseWait); err != nil {
			return nil, err
		}
		text, err := v.call(ctx, soapTimeout, v.read("HttpNfcLease", []string{"state", "info", "error"}, lease))
		if err != nil {
			return nil, err
		}
		switch first(`<name>state</name>\s*<val[^>]*>([^<]+)</val>`, text) {
		case "error":
			return nil, failed("NFC lease error: %s", either(unescape(tag("localizedMessage", text)), "Unknown lease error"))
		case "ready":
			return v.filesIn(text), nil
		}
	}
	return nil, failed("NFC lease did not become ready within 60s")
}

func (v *VSphere) filesIn(text string) []ExportFile {
	var out []ExportFile
	for _, m := range pattern(`<deviceUrl>([\s\S]*?)</deviceUrl>`).FindAllStringSubmatch(text, -1) {
		// The host gives a * where it does not know its own name.
		at := strings.Replace(unescape(tag("url", m[1])), "https://*/", "https://"+v.authority()+"/", 1)
		if at != "" {
			out = append(out, ExportFile{Key: tag("key", m[1]), Target: tag("targetId", m[1]), URL: at, Size: number(tag("fileSize", m[1])), Disk: strings.Contains(m[1], "<disk>true</disk>")})
		}
	}
	return out
}

func (v *VSphere) endExport(ctx context.Context, method, lease, more string) {
	_, _ = v.call(ctx, soapTimeout, fmt.Sprintf(`<urn:%[1]s><urn:_this type="HttpNfcLease">%[2]s</urn:_this>%[3]s</urn:%[1]s>`, method, escape(lease), more))
}

// ExportProgress keeps an export open. Nobody waits for the answer.
func (v *VSphere) ExportProgress(ctx context.Context, lease string, percent int) {
	v.endExport(ctx, "HttpNfcLeaseProgress", lease, fmt.Sprintf(`<urn:percent>%d</urn:percent>`, min(99, max(0, percent))))
}

// CompleteExport ends an export that went well.
func (v *VSphere) CompleteExport(ctx context.Context, lease string) {
	v.endExport(ctx, "HttpNfcLeaseComplete", lease, "")
}

// AbortExport gives an export up. why is shown in vSphere.
func (v *VSphere) AbortExport(ctx context.Context, lease, why string) {
	if why != "" {
		why = escape(head(why, 500))
		why = `<urn:fault><urn:fault xsi:type="urn:SystemError" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><urn:reason>` + why + `</urn:reason></urn:fault><urn:localizedMessage>` + why + `</urn:localizedMessage></urn:fault>`
	}
	v.endExport(ctx, "HttpNfcLeaseAbort", lease, why)
}

// leaseWait is the time between two looks at an export.
var leaseWait = 2 * time.Second
