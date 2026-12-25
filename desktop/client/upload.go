package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
)

// Shelf is a storage as one node sees it.
type Shelf struct{ Cluster, Node, Storage string }

func (v Shelf) path() string {
	return onNode(v.Cluster, v.Node) + "/storage/" + url.PathEscape(v.Storage)
}

// Importable is what a storage calls the disks a guest can be made from. The
// other kinds of files are Discs and Templates.
const Importable = "import"

// partSize is the largest part of a file the server takes at once.
const partSize = 5 << 20

// Upload sends a file to a storage and waits until the storage has it. sent
// hears how many bytes are there. It returns the name of the file in Proxmox.
// When ctx ends, the server gives the upload up and the storage keeps nothing.
func (c *Client) Upload(ctx context.Context, to Shelf, kind, name string, size int64, file io.Reader, sent func(int64)) (string, error) {
	id := rand.Text()
	send := func(ctx context.Context, header map[string]string, body []byte) (int, uploaded, error) {
		header["X-Upload-Id"] = id
		q := request{method: http.MethodPost, path: to.path() + "/upload", kind: "application/octet-stream", accept: "application/json", header: header}
		if body != nil {
			q.body = bytes.NewReader(body)
		}
		res, err := c.do(ctx, q)
		if err != nil {
			return 0, uploaded{}, err
		}
		out, err := decode[uploaded](res, q.path)
		return res.StatusCode, out, err
	}
	giveUp := func(err error) (string, error) {
		late, cancel := context.WithTimeout(context.WithoutCancel(ctx), deadline)
		defer cancel()
		if res, err := c.do(late, request{method: http.MethodDelete, path: to.path() + "/upload", accept: "application/json", header: map[string]string{"X-Upload-Id": id}}); err == nil {
			_ = res.Body.Close()
		}
		return "", err
	}
	part, done := make([]byte, partSize), int64(0)
	for index := 0; index == 0 || done < size; index++ {
		n, err := io.ReadFull(file, part[:min(partSize, size-done)])
		if err != nil {
			return giveUp(fmt.Errorf("the file cannot be read: %w", err))
		}
		body, tries := part[:n], 0
		for {
			status, _, err := send(ctx, map[string]string{"X-Chunk-Index": strconv.Itoa(index), "X-Total-Size": strconv.FormatInt(size, 10), "X-File-Name": name, "X-Content-Type": kind}, body)
			if err == nil && status != http.StatusAccepted {
				break
			}
			if err == nil {
				body = nil // the server has the part and still writes it
				continue
			}
			if ctx.Err() != nil || tries == 4 || !passing(err) {
				return giveUp(err)
			}
			tries++
			select {
			case <-ctx.Done():
				return giveUp(ctx.Err())
			case <-time.After(time.Duration(tries) * time.Second):
			}
		}
		done += int64(n)
		sent(done)
	}
	// Proxmox answers when it has checked the whole file.
	_, end, err := send(ctx, map[string]string{"X-Finalize": "1"}, nil)
	if err != nil {
		return giveUp(err)
	}
	if end.Task != "" {
		if err := c.Finish(ctx, to.Cluster, to.Node, end.Task); err != nil {
			return "", err
		}
	}
	return volume(to.Storage, kind, end.Name), nil
}

// passing reports whether an error may be over soon, such as a lost connection.
func passing(err error) bool {
	var refused *Error
	return !errors.As(err, &refused) || slices.Contains([]int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout}, refused.Status)
}

type uploaded struct {
	Task string `json:"data"`
	Name string `json:"filename"`
}

// volume is the name Proxmox gives a file on a storage.
func volume(storage, kind, name string) string { return storage + ":" + kind + "/" + name }

// FetchFile makes a node fetch a file from an address to a storage. sum is its
// SHA-256, SHA-384 or SHA-512, or "". It returns the task.
func (c *Client) FetchFile(ctx context.Context, to Shelf, kind, name, address, sum string, verify bool) (string, error) {
	body := map[string]any{"url": address, "content": kind, "filename": name, "verifyCertificates": verify}
	if sum != "" {
		algorithm := map[int]string{64: "sha256", 96: "sha384", 128: "sha512"}[len(sum)]
		if algorithm == "" {
			return "", errors.New("the checksum must be a SHA-256, SHA-384 or SHA-512")
		}
		body["checksum"], body["checksumAlgorithm"] = sum, algorithm
	}
	a, err := Send[data[string]](ctx, c, http.MethodPost, to.path()+"/download-url", body)
	return a.Data, err
}
