package servertest

import (
	"io"
	"testing"
)

// A server may log after its test is over.
func TestLateLog(t *testing.T) {
	var log io.Writer
	t.Run("over soon", func(t *testing.T) { log = output(t) })
	if _, err := log.Write([]byte("late")); err != nil {
		t.Error(err)
	}
}
