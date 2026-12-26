package portal

import "github.com/a-h/templ"

func init() {
	add(area{title: "Overview", menu: first, in: everywhere, pages: []page{{show: overview}}})
	add(area{path: "account", title: "Account", in: everywhere, pages: []page{{show: ownAccount}}})
}

func overview(v *visit) templ.Component { return overviewPage(v) }

func ownAccount(v *visit) templ.Component { return accountPage(v) }
