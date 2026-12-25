-- Reports that are sent by e-mail, written by the Go server. See
-- docs/reports.md. All times are in UTC. owner_id has no foreign key, because
-- the row stays when the user is gone.
CREATE TABLE "report_mailings" (
    "id" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "parts" TEXT[] NOT NULL,
    "recipients" TEXT[] NOT NULL,
    "every" TEXT NOT NULL,
    "day" INTEGER NOT NULL DEFAULT 1,
    "hour" INTEGER NOT NULL,
    "zone" TEXT NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "owner_id" TEXT NOT NULL,
    "next_at" TIMESTAMP(3) NOT NULL,
    "last_at" TIMESTAMP(3),
    "last_error" TEXT NOT NULL DEFAULT '',

    CONSTRAINT "report_mailings_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "report_mailings_tenant_id_idx" ON "report_mailings"("tenant_id");
CREATE INDEX "report_mailings_next_at_idx" ON "report_mailings"("next_at");

ALTER TABLE "report_mailings" ADD CONSTRAINT "report_mailings_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE CASCADE ON UPDATE CASCADE;
