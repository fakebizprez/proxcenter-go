package mcp

func init() {
	add(
		tool{name: "list_tenants", entry: "tenants-list", foreign: true, list: "data",
			about: "List the tenants of the provider."},
		tool{name: "get_showback_report", entry: "admin-showback-report", foreign: true, list: "data.tenants",
			about: "Show what each tenant used in a month or on a day, and what it costs.",
			args: []arg{{name: "month", optional: true, about: "The month, such as 2026-12. This month when missing."},
				{name: "date", optional: true, about: "One day instead, such as 2026-12-24."}}},
	)
	without("get_showback_report has the same numbers", "admin-showback-export")
	without("an agent must not hand out rights, or look for who has them", "tenant-get", "tenant-users-list", "tenant-create", "tenant-update", "tenant-delete", "tenant-user-add", "tenant-user-remove",
		"rbac-roles-list", "rbac-role-get", "rbac-permissions-list", "rbac-assignments-list", "rbac-assignment-get", "rbac-assignment-create", "rbac-assignment-update", "rbac-assignment-delete",
		"users-list", "user-get", "user-create", "user-update", "user-delete",
		"service-accounts-list", "service-account-get", "service-account-tokens-list", "service-account-create", "service-account-update", "service-account-delete",
		"service-account-token-create", "service-account-token-delete", "service-account-token-rotate",
		"tenant-oidc-connection-get", "tenant-oidc-connection-update", "tenant-oidc-connection-delete")
}
