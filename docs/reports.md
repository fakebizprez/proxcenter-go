# Reports

A report is one file about the infrastructure over a day, a week or a month. ProxCenter made its reports in the closed service. These are our own. The capacity report and the reports of compliance checks are separate and stay as they are.

## What is in it

Somebody chooses the parts:

- **Clusters:** nodes and guests of each cluster, and what they use now.
- **Availability:** how long clusters and nodes were up, and whether the policies of `docs/availability.md` were met.
- **Load:** the guests that used most, from `docs/load.md`.
- **Backups:** guests that no backup job covers.
- **Alerts:** open alerts, and the incidents of that time.

The server reads each part through the same route that the app uses, with the rights of the person the report is for. Somebody who may not see a part gets a line that says so. A cluster that does not answer leaves a line too, and the rest of the report is still made.

The file is a PDF when the program that prints is set up (`PROXCENTER_REPORTING_URL`), and a web page in one file otherwise.

## By e-mail

- A report can be sent every day, on a day of the week, or on a day of the month up to the 28th, at an hour in a time zone of choice. It covers the day, week or month before.
- It goes over the mail server that alerts use, to at most 20 addresses.
- It is made with the rights that its owner has at that moment. The owner is who saved it last. When that person is gone, disabled or no longer in the tenant, nothing is sent and the list says so.
- One Go server sends, under the lease `reports`. It sets the next time before it sends, so a crash never sends a report twice. After a failure the list shows why, and somebody can send it by hand. It is not tried again by itself.

## Who

Reports are for the provider and for tenants with clusters of their own. To make a report, somebody needs `reports.view`. To set up what is sent, `reports.manage`. Both must hold for the whole tenant. Every change and every report sent by hand is in the audit log. A report leaves the server, so whoever sets one up decides who outside gets to read it.
