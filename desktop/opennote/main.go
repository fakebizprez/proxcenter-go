// Command opennote opens the secret note of a guest without ProxCenter, from the
// configuration of the guest in Proxmox or in a backup, or from its notes copied
// out of Proxmox.
//
//	opennote [-kit recovery.json] 100.conf
//
// The passphrase is the one from when the note was saved. With the recovery file
// of the app, today's passphrase opens earlier notes too.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"

	"golang.org/x/term"

	"github.com/fakebizprez/proxcenter-go/desktop/client/sealed"
)

func main() {
	kit := flag.String("kit", "", "the recovery `file` of the app")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: opennote [-kit recovery.json] <configuration or notes of a guest>")
		os.Exit(2)
	}
	text, err := open(flag.Arg(0), *kit, passphrase)
	if err != nil {
		fmt.Fprintln(os.Stderr, "opennote:", err)
		os.Exit(1)
	}
	fmt.Println(text)
}

func open(file, kit string, ask func() (string, error)) (string, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	note, err := find(string(raw))
	if err != nil {
		return "", err
	}
	var lock *sealed.Lock
	if kit != "" {
		if lock, err = readKit(kit); err != nil {
			return "", err
		}
	}
	secret, err := ask()
	if err != nil {
		return "", err
	}
	if k, err := note.Unlock(secret); err == nil {
		return k.Open(note)
	}
	if lock == nil {
		return "", sealed.ErrPassphrase
	}
	keys, err := lock.Recover(secret)
	if err != nil {
		return "", err
	}
	for _, k := range keys {
		if k.Name() == note.Key {
			return k.Open(note)
		}
	}
	return "", errors.New("the passphrase is not the one of this note, and the recovery file has no key for it")
}

var block = regexp.MustCompile(`<!-- pxc-secure:v1:\S+ -->`)

// find looks for the note in a text, and in the comment lines at the top of a
// configuration, where Proxmox writes some letters as percent signs and digits.
func find(text string) (sealed.Note, error) {
	if m := block.FindString(text); m != "" {
		return sealed.Read(m)
	}
	var lines []string
	for line := range strings.Lines(text) {
		rest, comment := strings.CutPrefix(strings.TrimRight(line, "\r\n"), "#")
		if !comment {
			break
		}
		if plain, err := url.PathUnescape(rest); err == nil {
			rest = plain
		}
		lines = append(lines, rest)
	}
	if m := block.FindString(strings.Join(lines, "\n")); m != "" {
		return sealed.Read(m)
	}
	return sealed.Note{}, errors.New("there is no secret note in this file")
}

func readKit(file string) (*sealed.Lock, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var kit struct {
		Format string `json:"format"`
		sealed.Lock
	}
	if err := json.Unmarshal(raw, &kit); err != nil || kit.Format != "pxc-secure-kit:v1" {
		return nil, errors.New(file + " is no recovery file")
	}
	return &kit.Lock, nil
}

// passphrase asks on the terminal, or reads the first line of what is sent.
func passphrase() (string, error) {
	if in := int(os.Stdin.Fd()); term.IsTerminal(in) {
		fmt.Fprint(os.Stderr, "Passphrase: ")
		raw, err := term.ReadPassword(in)
		fmt.Fprintln(os.Stderr)
		return string(raw), err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err == io.EOF {
		err = nil
	}
	return strings.TrimRight(line, "\r\n"), err
}
