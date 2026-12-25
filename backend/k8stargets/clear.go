package k8stargets

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// notEmpty is the code of ClearFolder for files that did not go, or that came
// meanwhile where it had been already.
const notEmpty = "not_empty"

const atOnce = 8 // files deleted at the same time

// ownName is the last part of the name of a folder that ClearFolder takes.
var ownName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{9,}$`)

// ClearFolder deletes all files in a folder that the server made for one thing, such
// as the backups of a database. folder is the name that Inside took. Its last part
// needs 10 characters, because the server puts something random in it: a name that a
// mistake left empty or half would stand for the files of others.
//
// deleted counts what is surely gone, and problem is a code of Check, or “not_empty”.
// It can be called again after either. In a bucket that keeps old versions, those stay.
func (t *Target) ClearFolder(ctx context.Context, c *api.Call, folder string) (deleted int, problem string, err error) {
	if !folderRule.MatchString(folder) || !straight(folder) || !ownName.MatchString(path.Base(folder)) {
		return 0, "", fmt.Errorf("k8stargets: %q is no folder of one thing alone", folder)
	}
	guard, allowed, err := t.guard(c)
	if err != nil {
		return 0, "", err
	}
	if !allowed {
		return 0, blocked, nil
	}
	client := t.client(guard, patience)
	defer client.CloseIdleConnections()
	prefix, last := t.Inside(folder)+"/", ""
	for {
		files, code := t.files(ctx, guard, prefix)
		if code != "" {
			return deleted, code, context.Cause(ctx)
		}
		if len(files) == 0 {
			return deleted, "", nil
		}
		// Before the first one goes: a server may overlook the prefix, or read
		// “a/../b” as “b”. A bucket lists in the order of the keys, so one that is not
		// behind all others did not go, or is new.
		behind := last
		for _, f := range files {
			switch {
			case !strings.HasPrefix(f.Key, prefix), !straight(f.Key):
				return deleted, badAnswer, nil
			case f.Key <= last:
				return deleted, notEmpty, nil
			}
			behind = max(behind, f.Key)
		}
		gone, code := t.drop(ctx, client, files)
		if deleted += gone; code != "" {
			return deleted, code, context.Cause(ctx)
		}
		last = behind
	}
}

// straight reports whether a key has no part that leads elsewhere.
func straight(key string) bool {
	for part := range strings.SplitSeq(key, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

// drop deletes files, a few at a time. After one that stays it begins no other.
func (t *Target) drop(ctx context.Context, client *http.Client, files []Object) (deleted int, problem string) {
	var (
		mu   sync.Mutex
		work sync.WaitGroup
		at   int
	)
	next := func() (key string, ok bool) {
		mu.Lock()
		defer mu.Unlock()
		if problem != "" || at == len(files) {
			return "", false
		}
		at++
		return files[at-1].Key, true
	}
	for range atOnce {
		work.Go(func() {
			for key, ok := next(); ok; key, ok = next() {
				code := t.dropOne(ctx, client, key)
				mu.Lock()
				if code == "" {
					deleted++
				} else if problem == "" {
					problem = code
				}
				mu.Unlock()
			}
		})
	}
	work.Wait()
	return deleted, problem
}

func (t *Target) dropOne(ctx context.Context, client *http.Client, key string) (problem string) {
	q, err := t.request(ctx, http.MethodDelete, key, "")
	if err != nil {
		return unreachable
	}
	res, err := client.Do(q)
	if err != nil {
		return reason(err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, largest)) // so that the connection is used again
	switch s := res.StatusCode; {
	case s >= 200 && s < 300, s == http.StatusNotFound:
		return ""
	case s == http.StatusUnauthorized, s == http.StatusForbidden:
		return noAccess
	}
	return badAnswer
}
