// Package ui has the parts that the pages of the portal are built from. A page
// uses them for everything they cover, so that all pages look and read alike.
// The package sample shows each of them in use, and builds whole pages. The
// package uitest checks what a page became.
//
// What holds something is followed by With and its contents, the rest stands
// alone:
//
//	@ui.Frame{Title: "Machines", Menu: v.menu}.With() {
//		@ui.Head{Title: "Machines", Acts: []ui.Button{{Word: "New machine", Look: ui.Main, To: "/portal/machines/new"}}}
//		@ui.Part{Title: "Size"}.With() {
//			@ui.Facts{{Name: "Processors", Is: ui.Text("4 cores")}}
//		}
//	}
//
// The rules of the look:
//
//   - A page is a Frame with one Head and then Parts. Lines divide it. There are
//     no boxes, no shadows and no colors of your own.
//   - A state is a State, never a color alone. A figure that could not be read is
//     Unknown, never 0.
//   - Words say what a person can do or what happened, in short sentences,
//     without exclamation marks. A button says what it does ("Delete web-01"),
//     and the same thing is called the same on every page.
//   - No address, name or text is written into HTML by hand. A string in a
//     template is always escaped.
//
// These classes of the stylesheet have no part here, because they are one word
// in a template: quiet for what matters less, small, mono for addresses, keys and
// codes, num for figures in a column, pair around fields side by side, or between
// two ways to go on, and hidden for what only a screen reader says.
//
// After a change to a template, run
//
//	go test ./backend/portal/templates -update
//
// A template never imports templ itself, because the generated code does.
package ui
