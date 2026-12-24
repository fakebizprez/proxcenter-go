// Package ids makes the ids of new rows, in the forms Node gives them.
package ids

import (
	"crypto/rand"
	"fmt"
)

const letters = "useandom-26T198340PX75pxJACKVERYMINDBUSHWOLF_GQZbfghjklqvwyzrict"

// Nano returns n random characters, as nanoid makes them. Most rows have 21.
func Nano(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails
	for i := range b {
		b[i] = letters[b[i]&63]
	}
	return string(b)
}

// UUID returns a random UUID.
func UUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// CUID returns an id with the form of Prisma's cuid(): a c and 24 letters and
// digits. Here all of them are random.
func CUID() string {
	const letters = "0123456789abcdefghijklmnopqrstuvwxyz"
	out := []byte{'c'}
	for len(out) < 25 {
		var b [32]byte
		_, _ = rand.Read(b[:])
		for _, v := range b {
			if int(v) < 256/36*36 && len(out) < 25 { // so that each is as likely
				out = append(out, letters[v%36])
			}
		}
	}
	return string(out)
}
