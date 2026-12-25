-- Incidents with their alerts, notes and tasks, written by the Go server. See
-- docs/incidents.md. All times are in UTC.
CREATE TABLE "incidents" (
    "id" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "severity" TEXT NOT NULL,
    "started_at" TIMESTAMP(3) NOT NULL,
    "ended_at" TIMESTAMP(3),
    "cause" TEXT NOT NULL DEFAULT '',
    "effect" TEXT NOT NULL DEFAULT '',
    "created_by" TEXT NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "incidents_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "incidents_tenant_id_started_at_idx" ON "incidents"("tenant_id", "started_at");

-- A copy of an alert. The alert itself may be gone.
CREATE TABLE "incident_alerts" (
    "incident_id" TEXT NOT NULL,
    "alert_id" TEXT NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "severity" TEXT NOT NULL,
    "message" TEXT NOT NULL,
    "first_seen_at" TIMESTAMP(3) NOT NULL,
    "last_seen_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "incident_alerts_pkey" PRIMARY KEY ("incident_id", "alert_id")
);

-- kind is "note", "task", or "event" for what the server noted.
CREATE TABLE "incident_entries" (
    "id" TEXT NOT NULL,
    "incident_id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "text" TEXT NOT NULL,
    "at" TIMESTAMP(6) NOT NULL,
    "author_id" TEXT NOT NULL,
    "author" TEXT NOT NULL,
    "edited_at" TIMESTAMP(3),
    "done_at" TIMESTAMP(3),
    "done_by" TEXT NOT NULL DEFAULT '',

    CONSTRAINT "incident_entries_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "incident_entries_incident_id_at_idx" ON "incident_entries"("incident_id", "at");

ALTER TABLE "incidents" ADD CONSTRAINT "incidents_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_alerts" ADD CONSTRAINT "incident_alerts_incident_id_fkey" FOREIGN KEY ("incident_id") REFERENCES "incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_entries" ADD CONSTRAINT "incident_entries_incident_id_fkey" FOREIGN KEY ("incident_id") REFERENCES "incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;
