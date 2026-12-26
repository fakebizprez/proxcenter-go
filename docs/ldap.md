# Sign-in with a directory

ProxCenter kept the settings of an LDAP directory, but only its closed service asked the directory. This is our own design. It uses the settings that are there, in `ldap_config`.

## Asking the directory

1. The server connects. `ldaps://` is encrypted from the start. On `ldap://` it asks for encryption with StartTLS. Only a directory that does not know StartTLS is talked to in the clear, and the log warns about that at each sign-in. Someone who can change the traffic can make a directory look like that, so `ldaps://` is the better choice.
2. A certificate must be good: from an authority of the system or the one in the settings. Only the setting that turns the check off changes this.
3. It signs in with the account of the settings, or without one if there is none.
4. It looks for one entry with the filter, where `{{username}}` is what the user typed, made harmless. No entry, or more than one, ends the sign-in.
5. It signs in as that entry with the password of the user. An empty password never gets this far, because directories take it as a sign-in without a name.

## Afterwards

- A wrong password counts against the account, an unknown name only against the address of the user, and trouble with the directory against nobody. The user always reads the same words. The log and the audit log have the reason.
- When only some groups are allowed, someone outside of them is refused before any account is made. This setting needs at least one group. Without any, nobody signs in through the directory.
- The address of the entry finds the account, or a new account is made in the provider's tenant. An account of a tenant's own identity provider is never taken over, and neither is a service account.
- The directory owns the account from then on. Its local password is deleted and everybody who is signed in with the account is signed out, unless it is meant for emergencies or belongs to the last super admin who has one.
- Someone with a second factor has to enter its code here too, before anything about the account changes.
- The first row of the group mapping that fits gives the role. Someone who left all mapped groups falls back to the default role at the next sign-in. Node kept the old role in that case. That would leave a person who lost the administrators' group an administrator, so we do not.
- A role that an administrator gave by hand stays, and then the mapping does nothing.
- Groups count only when the entry names them itself. Groups inside of groups are not followed.
