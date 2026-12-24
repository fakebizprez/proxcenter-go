package settings

import "crypto/rand"

const lower = "abcdefghijklmnopqrstuvwxyz0123456789"

// RandomText returns n random characters of an alphabet.
func RandomText(alphabet string, n int) string {
	out := make([]byte, 0, n)
	limit := 256 - 256%len(alphabet) // so that every character is as likely
	for len(out) < n {
		buf := make([]byte, n)
		_, _ = rand.Read(buf) // never fails
		for _, b := range buf {
			if int(b) < limit && len(out) < n {
				out = append(out, alphabet[int(b)%len(alphabet)])
			}
		}
	}
	return string(out)
}

// NewCUID returns an id in the form Prisma gives a row by default.
func NewCUID() string { return "c" + RandomText(lower, 24) }

// NewNanoid returns an id in the form of the library nanoid.
func NewNanoid() string {
	return RandomText(lower+"ABCDEFGHIJKLMNOPQRSTUVWXYZ_-", 21)
}
