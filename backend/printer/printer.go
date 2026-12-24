// Package printer makes PDF files of pages, with the program that runs beside
// the server for this.
package printer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const (
	mostPDF = 64 << 20
	longest = 30 * time.Second
)

// client never goes through a proxy: a report shows the inside of a cluster.
var client = &http.Client{Transport: &http.Transport{MaxIdleConns: 10, IdleConnTimeout: time.Minute}}

// Print makes a PDF of a page. address is that of the program, from
// PROXCENTER_REPORTING_URL. The text of an error is fit for the user.
func Print(ctx context.Context, address, html string) ([]byte, error) {
	if address == "" {
		return nil, errors.New("PDF renderer not configured (PROXCENTER_REPORTING_URL unset)")
	}
	ctx, stop := context.WithTimeout(ctx, longest)
	defer stop()
	failed := func() error {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return errors.New("renderer timed out")
		}
		return errors.New("fetch failed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address+"/render", strings.NewReader(html))
	if err != nil {
		return nil, failed()
	}
	req.Header.Set("Content-Type", "text/html")
	res, err := client.Do(req)
	if err != nil {
		return nil, failed()
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, mostPDF))
	if res.StatusCode >= 300 {
		why := []rune(string(body[:min(800, len(body))]))
		return nil, fmt.Errorf("renderer returned %d: %s", res.StatusCode, string(why[:min(200, len(why))]))
	}
	if err != nil {
		return nil, failed()
	}
	return body, nil
}

var (
	slashes = regexp.MustCompile(`[/\\]+`)
	quotes  = regexp.MustCompile("[\"'`<>]+")
	dots    = regexp.MustCompile(`\.\.+`)
	spaces  = regexp.MustCompile(`\s+`)
	dashes  = regexp.MustCompile(`-+`)
)

// FileName makes a text safe as the name of a file and in a header.
func FileName(s string) string {
	s = quotes.ReplaceAllString(slashes.ReplaceAllString(dots.ReplaceAllString(s, ""), "-"), "-")
	s = dashes.ReplaceAllString(spaces.ReplaceAllString(s, ""), "-")
	s = strings.TrimSuffix(strings.TrimPrefix(s, "-"), "-")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// Escape makes a text safe inside HTML, also in an attribute.
var Escape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace

// Send answers with a PDF as a file to keep.
func Send(w http.ResponseWriter, name string, pdf []byte) {
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = w.Write(pdf) // the reader may have left
}
