package sealed

import (
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// web.json was made by the code of the web interface, see testdata/web.ts.
//
//go:embed testdata/web.json
var made []byte

type web struct {
	Text, First, Second, Third         string
	FirstLock, SecondLock, ThirdLock   Lock
	FirstNote, SecondNote, ProofSecret string
}

func vectors(t *testing.T) (v web) {
	t.Helper()
	if err := json.Unmarshal(made, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func open(t *testing.T, keys []*Key, block string) (string, error) {
	t.Helper()
	n, err := Read(block)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if k.Name() == n.Key {
			return k.Open(n)
		}
	}
	return "", errors.New("no key")
}

func TestNotesOfTheWeb(t *testing.T) {
	v := vectors(t)
	for _, c := range []struct {
		lock             Lock
		passphrase, note string
		want             string
	}{
		{v.FirstLock, v.First, v.FirstNote, v.Text},
		{v.FirstLock, "Café am Morgen", v.FirstNote, v.Text}, // one letter instead of two, and no space
		{v.SecondLock, v.Second, v.SecondNote, "later"},
		{v.SecondLock, v.Second, v.FirstNote, v.Text},
		{v.ThirdLock, v.Third, v.FirstNote, v.Text}, // through two changes
		{v.ThirdLock, v.Third, v.SecondNote, "later"},
	} {
		keys, err := c.lock.Open(c.passphrase)
		if err != nil {
			t.Fatalf("%q: %v", c.passphrase, err)
		}
		if got, err := open(t, keys, c.note); err != nil || got != c.want {
			t.Errorf("%q opens %q %v", c.passphrase, got, err)
		}
	}
	if _, err := v.SecondLock.Open(v.First); !errors.Is(err, ErrPassphrase) {
		t.Errorf("the earlier passphrase opens the new lock: %v", err)
	}
	keys, err := v.FirstLock.Open(v.First)
	if err != nil {
		t.Fatal(err)
	}
	if _, proof, err := keys[0].Change(v.Second); err != nil || proof != v.ProofSecret {
		t.Errorf("the proof is %q, the web sends %q, %v", proof, v.ProofSecret, err)
	}
	if _, err := open(t, keys, v.SecondNote); err == nil {
		t.Error("the first key opens a note from after the change")
	}
	n, err := Read(v.FirstNote)
	if err != nil {
		t.Fatal(err)
	}
	if k, err := n.Unlock(v.First); err != nil || k.Name() != n.Key {
		t.Errorf("the note alone: %v", err)
	}
	if _, err := n.Unlock("something else entirely"); !errors.Is(err, ErrPassphrase) {
		t.Errorf("a wrong passphrase: %v", err)
	}
}

func TestSealAndChange(t *testing.T) {
	first, err := New("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	const text = "a secret\nwith two lines"
	note, err := first.Seal(text)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := first.Seal(text); again == note {
		t.Error("the same text gives the same note")
	}
	second, _, err := first.Change("staple battery horse")
	if err != nil {
		t.Fatal(err)
	}
	third, _, err := second.Change("a third one, longer")
	if err != nil || len(third.Earlier) != 2 {
		t.Fatalf("%d earlier keys, %v", len(third.Earlier), err)
	}
	keys, err := third.Lock.Open("a third one, longer")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := open(t, keys, note); err != nil || got != text {
		t.Errorf("after two changes it says %q %v", got, err)
	}
	if _, err := keys[1].Seal("x"); err == nil {
		t.Error("an earlier key seals")
	}
	if _, _, err := keys[1].Change("another passphrase"); err == nil {
		t.Error("an earlier key can be changed")
	}

	// Nothing about it can be changed, not even what is not encrypted.
	parts := strings.Split(note, ":")
	for i := 2; i < len(parts); i++ {
		if i == 4 { // digits
			continue
		}
		changed := append([]string{}, parts...)
		swap := byte('A')
		if i == 2 {
			swap = 'a'
		}
		if changed[i][1] == swap {
			swap++
		}
		changed[i] = changed[i][:1] + string(swap) + changed[i][2:]
		n, err := Read(strings.Join(changed, ":"))
		if err != nil {
			t.Fatal(i, err)
		}
		if _, err := first.Open(n); err == nil {
			t.Errorf("part %d was changed, and the note opens", i)
		}
	}
	n, _ := Read(strings.Replace(note, ":210000:", ":210001:", 1))
	if _, err := first.Open(n); !errors.Is(err, ErrChanged) {
		t.Errorf("other iterations: %v", err)
	}
	for _, bad := range []string{"", "x" + note, note + "x", strings.Replace(note, ":210000:", ":0210000000:", 1), strings.Replace(note, ":210000:", ":099999:", 1)} {
		if _, err := Read(bad); err == nil {
			t.Errorf("%q is a note", bad)
		}
	}
	if _, err := New("too short"); err == nil {
		t.Error("a short passphrase is taken")
	}
}
