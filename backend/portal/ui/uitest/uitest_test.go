package uitest

import (
	"slices"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	page := func(body string) string {
		return `<!DOCTYPE html><html lang="en"><head><title>A</title><link rel="stylesheet" href="/a.css"></head><body><h1>A</h1>` + body + `</body></html>`
	}
	for body, want := range map[string]string{
		`<label for="a">A</label><input id="a">`:                                                           "",
		`<label><input type="radio"><span>A</span></label>`:                                                "",
		`<input type="hidden" name="a">`:                                                                   "",
		`<input id="a">`:                                                                                   `<input id="a"> has no label`,
		`<label for="a"></label><select id="a"></select>`:                                                  `<select id="a"> has no label`,
		`<label for="b">B</label><textarea id="a"></textarea>`:                                             `<label for="b"> points to nothing, <textarea id="a"> has no label`,
		`<p id="a"></p><p id="a"></p>`:                                                                     `the id "a" is there twice`,
		`<div role="alert" else role="status">a</div>`:                                                     `<div> has a mistake of its template`,
		`<p style="color: red">a</p>`:                                                                      `<p style="color: red"> has a style of its own`,
		`<style>p { color: red }</style>`:                                                                  `<style> is a style inside of the page`,
		`<script src="/a.js"></script>`:                                                                    "",
		`<script>go()</script>`:                                                                            `<script> is a script inside of the page`,
		`<script src="https://a.example/a.js"></script>`:                                                   `<script src="https://a.example/a.js"> loads from another host`,
		`<img src="//a.example/a.png" alt="">`:                                                             `<img src="//a.example/a.png"> loads from another host`,
		`<img src="about:invalid#TemplFailedSanitizationURL" alt="">`:                                      `<img src="about:invalid#TemplFailedSanitizationURL"> shows nothing`,
		`<img src="/a.png">`:                                                                               `<img src="/a.png"> has no alt`,
		`<p onclick="go()">a</p>`:                                                                          `<p onclick="go()"> has a script of its own`,
		`<a href="javascript:go()">a</a>`:                                                                  `<a href="javascript:go()"> leads nowhere`,
		`<a href="about:invalid#TemplFailedSanitizationURL">a</a>`:                                         `<a href="about:invalid#TemplFailedSanitizationURL"> leads nowhere`,
		`<a href="">a</a>`:                                                                                 `<a href=""> leads nowhere`,
		`<a href="https://a.example/help">a</a>`:                                                           "",
		`<a href="/a"></a>`:                                                                                `<a href="/a"> has no words`,
		`<button aria-label="Close"></button>`:                                                             "",
		`<button><svg></svg></button>`:                                                                     `<button> has no words`,
		`<a href="#b">a</a>`:                                                                               `<a href="#b"> points to nothing`,
		`<h1>B</h1>`:                                                                                       `there are 2 headings of the page`,
		`<label for="a">A</label><input id="a" type="password" value="b">`:                                 `<input id="a"> shows a password`,
		`<label for="a">A</label><input id="a" aria-invalid="true">`:                                       `<input id="a"> does not say what is wrong`,
		`<label for="a">A</label><input id="a" aria-describedby="b">`:                                      `<input id="a"> points to nothing`,
		`<label for="a">A</label><input id="a"><p class="error" id="b">B</p>`:                              `<p id="b"> is an error that belongs to no field`,
		`<div class="field"><p class="error">B</p></div>`:                                                  `<p> is an error that belongs to no field`,
		`<span class="state is-on"><svg></svg>Running</span>`:                                              "",
		`<span class="state is-on">Running</span>`:                                                         `<span> is a state without a shape`,
		`<span class="state is-on"><svg></svg></span>`:                                                     `<span> is a state without a word`,
		`<table class="ledger"><tr><td>a</td><td data-name="B">b</td></tr></table>`:                        "",
		`<table class="ledger"><tr><td>a</td><td>b</td></tr></table>`:                                      `<td> has no name of its column`,
		`<table class="ledger"><tr><td>a</td><td></td></tr></table>`:                                       "",
		`<div class="row-acts"><button>Start<span class="hidden"> a</span></button></div>`:                 "",
		`<div class="row-acts"><button>Start</button></div>`:                                               `<button> does not say of which row it is`,
		`<label for="a">A</label><input id="a" autofocus><label for="b">B</label><input id="b" autofocus>`: `2 elements want the focus`,
		`<form action="https://a.example/"></form>`:                                                        `<form> sends to another host`,
		`<form><form><button>a</button></form></form>`:                                                     `a form is inside of another one`,
		`<form></form><form></form>`:                                                                       "",
		`<p>a <form><button>b</button></form></p>`:                                                         `<form> is inside of a paragraph, which ends there`,
		`<p>a <b>b</b></p><form></form>`:                                                                   "",
		`<p><table></table></p>`:                                                                           `<table> is inside of a paragraph, which ends there`,
	} {
		got := Check(page(body))
		slices.Sort(got)
		if strings.Join(got, ", ") != want {
			t.Errorf("%s\n\tfound %q\n\tnot   %q", body, got, want)
		}
	}
	if got := Check(`<p>a</p>`); len(got) != 3 {
		t.Errorf("a page without language, title and heading: %q", got)
	}
}
