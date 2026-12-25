package printer

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFileName(t *testing.T) {
	for in, want := range map[string]string{
		"capacity-All clusters-2026": "capacity-Allclusters-2026", `capacity-../../etc/"x"`: "capacity-etc-x", "a\r\nb: é<c>\x7f\x00": "ab:é-c-", "--": "", "€uro\u0085": "€uro",
	} {
		if got := FileName(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestPrint(t *testing.T) {
	status, answer := 200, "%PDF"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, _ := io.ReadAll(r.Body); r.URL.Path != "/render" || string(body) != "<p>" {
			t.Errorf("got %s %s", r.URL.Path, body)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	defer s.Close()
	if pdf, err := Print(t.Context(), s.URL, "<p>"); string(pdf) != "%PDF" || err != nil {
		t.Errorf("got %q, %v", pdf, err)
	}
	status, answer = 500, strings.Repeat("é", 500)
	if _, err := Print(t.Context(), s.URL, "<p>"); err == nil || err.Error() != "renderer returned 500: "+strings.Repeat("é", 200) {
		t.Errorf("got %v", err)
	}
	s.Close()
	if _, err := Print(t.Context(), s.URL, "<p>"); err == nil || err.Error() != "fetch failed" {
		t.Errorf("got %v", err)
	}
	if _, err := Print(t.Context(), "", "<p>"); err == nil {
		t.Error("printed without a printer")
	}
}

func TestSheet(t *testing.T) {
	const evil = `<script>"x"</script>&`
	s := Sheet{Color: "#123456", Logo: `data:x" onload="y`, Title: evil, Meta: evil}
	s.Heading(evil)
	s.Small(evil)
	s.Text(evil)
	s.Note(evil)
	s.Boxes(Box{evil, Cell{evil, `ok" onclick="x`}})
	s.Table(evil, []string{evil}, [][]Cell{{{evil, Bad}}})
	s.Table(evil, nil, nil)
	page := s.HTML()
	if strings.Contains(page, "<script") || strings.Contains(page, `" on`) {
		t.Error("a text is not escaped")
	}
	if n := strings.Count(page, "&lt;script&gt;"); n != 12 {
		t.Errorf("%d texts, not 12", n)
	}
	if !strings.Contains(page, "color: #123456") || !strings.Contains(page, `<td class="crit">`) {
		t.Error("the looks are not there")
	}
}
