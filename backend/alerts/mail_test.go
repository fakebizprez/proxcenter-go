package alerts

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestMailAny(t *testing.T) {
	k := apitest.New(t)
	at := func(port int) {
		t.Helper()
		apitest.Exec(t, k, fmt.Sprintf(`INSERT INTO settings (key, tenant_id, value) VALUES ('alert_messages', 'default', '{"email": {"host": "127.0.0.1", "port": %d, "security": "none", "from": "px@example.test"}}')
			ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`, port))
	}
	closed := func(err error) bool { return errors.As(err, new(Closed)) }
	all := []string{"left@example.test", "ann@example.test", "zoe@example.test"}
	if err := MailAny(t.Context(), k, all, "Title", "Text"); !errors.Is(err, ErrNoMail) {
		t.Errorf("without a mail server: %v", err)
	}
	letters, port := apitest.MailServer(t, "left@example.test")
	at(port)
	if err := Mail(t.Context(), k, all, "Title", "Text"); err == nil || closed(err) || len(letters) != 0 {
		t.Errorf("a letter that is for all of them: %v, and %d went out", err, len(letters))
	}
	if err := MailAny(t.Context(), k, all, "Title", "Text"); err != nil {
		t.Fatal(err)
	}
	if letter := <-letters; strings.Contains(letter, "left@") || !strings.Contains(letter, "RCPT TO:<ann@example.test>\r\nRCPT TO:<zoe@example.test>") || !strings.Contains(letter, "To: ann@example.test, zoe@example.test\r\n") {
		t.Errorf("the letter:\n%s", letter)
	}
	if err := MailAny(t.Context(), k, all[:1], "Title", "Text"); err == nil || closed(err) || len(letters) != 0 {
		t.Errorf("when nobody is taken: %v, and %d went out", err, len(letters))
	}
	at(1)
	for what, err := range map[string]error{"any": MailAny(t.Context(), k, all, "Title", "Text"), "all": Mail(t.Context(), k, all, "Title", "Text")} {
		if !closed(err) || !strings.Contains(err.Error(), "refused") {
			t.Errorf("a server that is away, for %s: %v", what, err)
		}
	}
}
