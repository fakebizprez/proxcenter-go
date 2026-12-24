package filerestore

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// noRoom is a file that does not fit on the disk of the server.
type noRoom struct {
	size, room int64 // size is -1 when not known
	folder     string
}

func (e noRoom) Error() string {
	needed := "only " + fmt.Sprint(mebibytes(e.room)) + " MiB available on the spool disk"
	if e.size >= 0 {
		needed = fmt.Sprintf("%d MiB needed, %d MiB available on the spool disk", mebibytes(e.size), mebibytes(e.room))
	}
	return "Not enough space to stage the file: " + needed + " (staging folder " + e.folder + ")"
}

// spool keeps one file on the disk of the server, because an agent takes it far
// slower than the backup gives it. free is what must stay free on the disk.
// Nothing is left behind, even when the server stops: the file has no name.
func spool(folder string, body io.Reader, size, free int64) (*os.File, int64, error) {
	if folder == "" {
		folder = filepath.Join(os.TempDir(), "proxcenter-guest-restore")
	}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return nil, 0, err
	}
	var disk syscall.Statfs_t
	if err := syscall.Statfs(folder, &disk); err != nil {
		return nil, 0, err
	}
	room := max(0, int64(disk.Bavail)*int64(disk.Bsize)-free)
	if size > room {
		return nil, 0, noRoom{size, room, folder}
	}
	f, err := os.CreateTemp(folder, "") // for this user only
	if err != nil {
		return nil, 0, err
	}
	if err := os.Remove(f.Name()); err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	n, err := io.Copy(f, io.LimitReader(body, room+1))
	if err != nil {
		err = archiveError(err)
	} else if n > room {
		err = noRoom{size, room, folder}
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return f, n, nil
}
