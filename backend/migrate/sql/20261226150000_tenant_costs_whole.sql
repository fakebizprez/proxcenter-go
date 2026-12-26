-- What tenants see of their costs, continued. See docs/tenant-costs.md.

-- Until when something of a history was deleted, by the name of its table. A month
-- that begins before that is not whole, however long the history is kept now.
CREATE TABLE "history_deleted" (
    "history" TEXT NOT NULL,
    "until" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "history_deleted_pkey" PRIMARY KEY ("history")
);

-- Until when an hour is counted. A clock that was set back counts nothing before that
-- again. It is empty in rows from before this migration.
ALTER TABLE "meter_hours" ADD COLUMN "counted_until" TIMESTAMP(3);
