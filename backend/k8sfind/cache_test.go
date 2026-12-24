package k8sfind

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Cache[int]
		if _, ok := c.Get("a:1"); ok {
			t.Error("an empty cache has something")
		}
		c.Put("a:1", 1, time.Minute)
		c.Put("ab:1", 2, time.Hour)
		if v, ok := c.Get("a:1"); !ok || v != 1 {
			t.Error("a fresh value is gone")
		}
		c.Forget("a")
		if _, ok := c.Get("a:1"); ok {
			t.Error("a forgotten value is there")
		}
		if v, ok := c.Get("ab:1"); !ok || v != 2 {
			t.Error("the value of another cluster is gone")
		}
		time.Sleep(time.Hour)
		if _, ok := c.Get("ab:1"); ok {
			t.Error("an old value is there")
		}
	})
}
