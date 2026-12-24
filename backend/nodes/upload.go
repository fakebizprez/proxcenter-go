package nodes

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	// chunkSize is the largest part a browser sends. One part of each upload is
	// held in memory, and the file never is.
	chunkSize = 5 << 20
	// chunkWait is how long a part may take to reach Proxmox before the browser
	// is told to ask again. A proxy in front of us gives up at 30 seconds.
	chunkWait = 25 * time.Second
	// uploadIdle ends an upload that nobody goes on with.
	uploadIdle = 10 * time.Minute
	// progressKept is how long the end of an upload can be read.
	progressKept = 30 * time.Second
)

// progress is what the page shows of an upload.
type progress struct {
	Sent   int64  `json:"bytesSent"`
	Total  int64  `json:"totalBytes"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// progressKey names an upload by who sends it. The browser makes up the id.
type progressKey struct{ user, id string }

// uploadKey also names the storage, so that nobody can go on with an upload
// elsewhere than where they were allowed to start it.
type uploadKey struct {
	progressKey
	connection, node, storage string
}

// uploads has the files on their way to Proxmox. The browser sends a file in
// parts, and each goes on at once in one request to the node.
type uploads struct {
	mu       sync.Mutex
	running  map[uploadKey]*upload
	progress map[progressKey]*progress
}

func newUploads() *uploads {
	return &uploads{running: map[uploadKey]*upload{}, progress: map[progressKey]*progress{}}
}

// upload is one file. The lock of uploads guards its fields, except those of the
// answer, which are set before answered closes.
type upload struct {
	key          uploadKey
	name         string
	size         int64 // of the file
	form         int64 // of the whole request
	closing      string
	hideHosts    []string
	node         http.RoundTripper
	request      *http.Request
	pipe         *io.PipeWriter
	cancel       context.CancelFunc
	idle         *time.Timer
	next         int
	got, sent    int64
	written      chan struct{} // closed when the last part taken is written
	busy, ending bool
	stopped      bool
	failed       error

	answered chan struct{}
	status   int
	answer   []byte
	err      error
}

const stoppedText = "Upload stopped by the operator"

func (u *uploads) show(c *api.Call) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if p := u.progress[progressKey{c.Caller.UserID, c.Param("uploadId")}]; p != nil {
		return c.JSON(http.StatusOK, *p)
	}
	return c.JSON(http.StatusOK, progress{Status: "unknown"})
}

func (u *uploads) receive(c *api.Call) error {
	switch h := c.R.Header; {
	case len(h.Values("X-Chunk-Index")) > 0:
		return u.part(c)
	case len(h.Values("X-Finalize")) > 0:
		return u.finish(c)
	}
	return api.Refuse(http.StatusBadRequest, "Missing X-Chunk-Index or X-Finalize header")
}

func keyOf(c *api.Call) uploadKey {
	return uploadKey{progressKey{c.Caller.UserID, c.R.Header.Get("X-Upload-Id")}, c.Param("id"), c.Param("node"), c.Param("storage")}
}

// uploadError is an answer that also names the upload.
func uploadError(status int, id, code, message string) error {
	body := map[string]string{"error": message, "uploadId": id}
	if code != "" {
		body["code"] = code
	}
	return &api.Refusal{Status: status, Body: body}
}

func uploadCancelled(id string) error {
	return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"cancelled": true, "uploadId": id}}
}

// mayUpload checks a file and returns the name it gets on the storage.
func mayUpload(c *api.Call, file string, kind *string) (string, error) {
	id, storage := c.Param("id"), c.Param("storage")
	infra, err := c.Infra()
	if err != nil {
		return "", err
	}
	if file != "" {
		if file, err = c.Tenants.UploadName(c.Context(), infra, c.Caller.Tenant, id, storage, file); err != nil {
			return "", err
		}
	}
	if err := c.Tenants.CheckStorageWrite(c.Context(), c.Clusters(), infra, c.Caller.Tenant, id, storage, tenant.Upload{Filename: file, Content: kind}); err != nil {
		return "", err
	}
	return file, inMask(infra, id, c.Param("node"))
}

func (u *uploads) part(c *api.Call) error {
	if err := c.Can("storage.upload", authz.Storage(c.Param("id"), c.Param("storage"))); err != nil {
		return err
	}
	header, key := c.R.Header, keyOf(c)
	if key.id == "" {
		key.id = ids.UUID()
	}
	index, err := strconv.Atoi(header.Get("X-Chunk-Index"))
	if err != nil || index < 0 {
		return api.Refuse(http.StatusBadRequest, "Invalid X-Chunk-Index header")
	}
	total, _ := strconv.ParseInt(header.Get("X-Total-Size"), 10, 64)
	kind := cmp.Or(header.Get("X-Content-Type"), "iso")
	if kind != "iso" && kind != "vztmpl" && kind != "import" {
		return api.Refuse(http.StatusBadRequest, fmt.Sprintf(`Proxmox does not accept "%s" files through its API. Place the file in the storage folder on the node.`, kind))
	}
	name, err := mayUpload(c, cmp.Or(header.Get("X-File-Name"), "upload"), &kind)
	if err != nil {
		return err
	}

	up, answer := u.expects(key, index)
	if answer != nil {
		return answer(c)
	}
	if c.R.ContentLength == 0 {
		return api.Refuse(http.StatusBadRequest, "Missing body")
	}
	part, err := io.ReadAll(io.LimitReader(c.R.Body, chunkSize+1))
	if err != nil {
		return uploadError(http.StatusBadRequest, key.id, "", fmt.Sprintf("Chunk %d was cut off in transit", index))
	}
	size, got := total, int64(0)
	if up != nil {
		u.mu.Lock()
		size, got = up.size, up.got
		u.mu.Unlock()
	}
	if len(part) > chunkSize || got+int64(len(part)) > size {
		return uploadError(http.StatusRequestEntityTooLarge, key.id, "", fmt.Sprintf("Chunk %d is larger than the upload allows", index))
	}
	var fresh *upload
	if up == nil {
		conn, err := c.PVE(key.connection)
		if errors.Is(err, proxmox.ErrNotFound) {
			return uploadCancelled(key.id)
		}
		if err != nil {
			return err
		}
		fresh, err = newUpload(key, name, kind, cmp.Or(header.Get("X-Mime-Type"), "application/octet-stream"), size, conn, c.Proxmox.Transport(conn))
		if err != nil {
			return err
		}
	}
	// Another request may have sent the same part while this one was read.
	up, written, answer := u.take(key, index, int64(len(part)), fresh)
	if up != fresh && fresh != nil {
		fresh.cancel()
	}
	if answer != nil {
		return answer(c)
	}
	if up == fresh {
		go up.send()
	}
	go u.write(up, part, total, written)
	return u.acknowledge(c, up, index)
}

type answer func(*api.Call) error

// expects returns the upload that waits for a part, nil for the first part of a
// new one, or the answer when the part does not come next.
func (u *uploads) expects(key uploadKey, index int) (*upload, answer) {
	u.mu.Lock()
	defer u.mu.Unlock()
	up := u.running[key]
	refuse := func(err error) (*upload, answer) { return nil, func(*api.Call) error { return err } }
	switch {
	case up == nil && index == 0:
		return nil, nil
	case up == nil:
		return refuse(uploadError(http.StatusConflict, key.id, "UPLOAD_SESSION_LOST", "The upload was interrupted on the server side. Start it again."))
	case index < up.next:
		return nil, func(c *api.Call) error { return u.acknowledge(c, up, index) }
	case index > up.next:
		return refuse(uploadError(http.StatusConflict, key.id, "UPLOAD_CHUNK_MISSING", fmt.Sprintf("Chunk %d never arrived. Start the upload again.", up.next)))
	case up.busy || up.ending:
		return refuse(uploadError(http.StatusTooManyRequests, key.id, "", fmt.Sprintf("Chunk %d is still being written", index-1)))
	}
	return up, nil
}

// take gives a part its turn. fresh is the upload to begin when there is none.
func (u *uploads) take(key uploadKey, index int, size int64, fresh *upload) (*upload, chan struct{}, answer) {
	up, answer := u.expects(key, index)
	if answer != nil {
		return nil, nil, answer
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	switch {
	case u.running[key] != up || up != nil && (up.next != index || up.busy || up.ending): // it changed since
		return nil, nil, func(*api.Call) error {
			return uploadError(http.StatusTooManyRequests, key.id, "", fmt.Sprintf("Chunk %d is still being written", index))
		}
	case up == nil && fresh == nil:
		return nil, nil, func(*api.Call) error { return uploadCancelled(key.id) }
	case up == nil:
		up = fresh
		u.running[key] = up
		u.set(up, progress{Total: up.size, Status: "transferring"}, true)
		up.idle = time.AfterFunc(uploadIdle, func() { u.abandon(up) })
	}
	up.idle.Reset(uploadIdle)
	up.next, up.got, up.busy, up.written = index+1, up.got+size, true, make(chan struct{})
	return up, up.written, nil
}

// quoted keeps a file name inside its quotes, as browsers do.
var quoted = strings.NewReplacer(`"`, "%22", "\r", "%0D", "\n", "%0A")

func newUpload(key uploadKey, name, kind, mime string, size int64, conn proxmox.Connection, node http.RoundTripper) (*upload, error) {
	boundary := "----ProxCenterUpload" + strings.ReplaceAll(ids.UUID(), "-", "")
	opening := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"content\"\r\n\r\n" + kind + "\r\n" +
		"--" + boundary + "\r\nContent-Disposition: form-data; name=\"filename\"; filename=\"" + quoted.Replace(name) + "\"\r\nContent-Type: " + mime + "\r\n\r\n"
	up := &upload{key: key, name: name, size: size, closing: "\r\n--" + boundary + "--\r\n", hideHosts: conn.HideHosts, node: node, answered: make(chan struct{})}
	up.form = int64(len(opening)) + size + int64(len(up.closing))
	ctx, cancel := context.WithCancel(context.Background())
	up.cancel = cancel
	reader, writer := io.Pipe()
	up.pipe = writer
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(conn.BaseURL, "/")+"/api2/json/nodes/"+proxmox.Escape(key.node)+"/storage/"+proxmox.Escape(key.storage)+"/upload", nil)
	if err != nil {
		cancel()
		return nil, err
	}
	request.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(strings.NewReader(opening), reader), reader}
	request.ContentLength = up.form
	request.Header.Set("Authorization", "PVEAPIToken="+string(conn.Token))
	request.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	up.request = request
	return up, nil
}

// send makes the request, whose body comes from the parts. It goes on when a
// request of the browser has ended.
func (up *upload) send() {
	defer close(up.answered)
	response, err := up.node.RoundTrip(up.request)
	if err != nil {
		up.err = err
		return
	}
	defer response.Body.Close()
	up.status = response.StatusCode
	up.answer, up.err = io.ReadAll(io.LimitReader(response.Body, 1<<20))
}

func (u *uploads) write(up *upload, part []byte, total int64, written chan struct{}) {
	_, err := up.pipe.Write(part)
	if err != nil {
		<-up.answered // the request is over, which is why the part did not go
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	defer close(written)
	up.busy = false
	if err == nil {
		up.sent += int64(len(part))
		if total <= 0 {
			total = up.form
		}
		u.set(up, progress{Sent: up.sent, Total: total, Status: "transferring"}, false)
		return
	}
	if !up.stopped {
		up.failed = up.err
		if up.failed == nil {
			up.failed = errors.New(up.refusal())
		}
		u.drop(up)
		u.set(up, progress{Sent: up.sent, Total: up.form, Status: "error", Error: up.words(up.failed)}, false)
	}
}

// drop forgets an upload and ends its request. The lock must be held.
func (u *uploads) drop(up *upload) {
	if u.running[up.key] == up {
		delete(u.running, up.key)
	}
	up.idle.Stop()
	up.cancel()
	_ = up.pipe.CloseWithError(errors.New(stoppedText))
}

// set shows the progress of an upload. An end is not taken back by a part that
// is still on its way, only by a new upload. The lock must be held.
func (u *uploads) set(up *upload, p progress, fresh bool) {
	key := up.key.progressKey
	if old := u.progress[key]; old != nil && !fresh && p.Status == "transferring" && old.Status != p.Status {
		return
	}
	u.progress[key] = &p
	if p.Status == "transferring" {
		return
	}
	time.AfterFunc(progressKept, func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		if u.progress[key] == &p {
			delete(u.progress, key)
		}
	})
}

func (u *uploads) abandon(up *upload) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.running[up.key] == up && !up.ending {
		u.cancelled(up)
	}
}

// cancelled ends an upload on purpose. The lock must be held.
func (u *uploads) cancelled(up *upload) {
	up.stopped = true
	u.drop(up)
	u.set(up, progress{Sent: up.sent, Total: up.form, Status: "cancelled"}, false)
}

// acknowledge answers once the last part taken has reached Proxmox, or says that
// it is still on its way.
func (u *uploads) acknowledge(c *api.Call, up *upload, index int) error {
	u.mu.Lock()
	written := up.written
	u.mu.Unlock()
	wait := time.NewTimer(chunkWait)
	defer wait.Stop()
	select {
	case <-written:
	case <-wait.C:
		return c.JSON(http.StatusAccepted, map[string]any{"pending": true, "chunkIndex": index, "uploadId": up.key.id})
	}
	u.mu.Lock()
	sent, stopped, failed := up.sent, up.stopped, up.failed
	u.mu.Unlock()
	switch {
	case stopped:
		return uploadCancelled(up.key.id)
	case failed != nil:
		c.Log.Error("cannot send an upload to Proxmox", "connection", up.key.connection, "node", up.key.node, "error", failed)
		return api.Refuse(http.StatusInternalServerError, up.words(failed))
	}
	return c.JSON(http.StatusOK, map[string]any{"ok": true, "chunkIndex": index, "bytesSent": sent})
}

// refusal is why Proxmox did not take the file.
func (up *upload) refusal() string {
	message := fmt.Sprintf("Proxmox returned %d", up.status)
	var body struct {
		Errors  json.RawMessage
		Message string
	}
	if json.Unmarshal(up.answer, &body) == nil {
		var b bytes.Buffer
		switch fields := string(body.Errors); {
		case fields != "" && fields != "null" && json.Compact(&b, body.Errors) == nil:
			message = b.String()
		case body.Message != "":
			message = body.Message
		}
	}
	return proxmox.HideHosts(message, up.hideHosts)
}

// words is the text of an error of the connection.
func (up *upload) words(err error) string { return proxmox.HideHosts(err.Error(), up.hideHosts) }

func (u *uploads) finish(c *api.Call) error {
	id, storage := c.Param("id"), c.Param("storage")
	if err := c.Can("storage.upload", authz.Storage(id, storage)); err != nil {
		return err
	}
	key := keyOf(c)
	u.mu.Lock()
	up := u.running[key]
	u.mu.Unlock()
	name := c.R.Header.Get("X-File-Name")
	if name == "" && up != nil {
		name = up.name
	}
	if _, err := mayUpload(c, name, nil); err != nil {
		return err
	}
	u.mu.Lock()
	up = u.running[key]
	if up == nil || up.ending {
		u.mu.Unlock()
		return api.Refuse(http.StatusBadRequest, "No streaming session found. Send chunks first.")
	}
	up.ending = true
	up.idle.Stop()
	written := up.written
	u.mu.Unlock()

	<-written
	if up.got == up.size { // nothing changes this any more
		if _, err := io.WriteString(up.pipe, up.closing); err == nil {
			_ = up.pipe.Close()
		}
		<-up.answered
	}

	end, refusal := up.end()
	u.mu.Lock()
	if up.stopped {
		refusal = uploadError(http.StatusInternalServerError, key.id, "", stoppedText)
	} else {
		u.set(up, end, false)
	}
	u.drop(up)
	u.mu.Unlock()
	if refusal != nil {
		c.Log.Error("an upload to Proxmox failed", "connection", id, "node", key.node, "error", end.Error)
		return refusal
	}
	var result struct{ Data any }
	_ = json.Unmarshal(up.answer, &result)
	recorded(c, audit.Entry{Action: "update", Category: "storage", ResourceType: "storage", ResourceID: storage,
		Details: map[string]any{"node": key.node, "connectionId": id, "operation": "upload"}})
	return c.JSON(http.StatusOK, map[string]any{"success": true, "data": result.Data, "uploadId": key.id, "filename": up.name})
}

// end is what is left to show of an upload that Proxmox answered, and the
// refusal when it did not take the file.
func (up *upload) end() (progress, error) {
	fail := func(status int, message string, p progress) (progress, error) {
		p.Status, p.Error = "error", message
		return p, uploadError(status, up.key.id, "", message)
	}
	switch {
	case up.got != up.size:
		return fail(http.StatusBadRequest, fmt.Sprintf("Only %d of %d bytes arrived", up.got, up.size), progress{})
	case up.err != nil:
		return fail(http.StatusInternalServerError, up.words(up.err), progress{})
	case up.status < 200 || up.status >= 300:
		return fail(up.status, up.refusal(), progress{Sent: up.sent, Total: up.form})
	}
	return progress{Sent: up.sent, Total: up.sent, Status: "done"}, nil
}

// stop ends an upload before the whole file has arrived.
func (u *uploads) stop(c *api.Call) error {
	if err := c.Can("storage.upload", authz.Storage(c.Param("id"), c.Param("storage"))); err != nil {
		return err
	}
	key := keyOf(c)
	if key.id == "" {
		return api.Refuse(http.StatusBadRequest, "Missing X-Upload-Id header")
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	up := u.running[key]
	if up == nil {
		return api.Refuse(http.StatusNotFound, "No upload in flight for this id")
	}
	u.cancelled(up)
	return c.JSON(http.StatusOK, map[string]any{"success": true, "uploadId": key.id, "bytesSent": up.sent})
}
