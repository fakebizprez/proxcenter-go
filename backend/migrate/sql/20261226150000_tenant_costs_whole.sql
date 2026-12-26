-- What tenants see of their costs, continued. See docs/tenant-costs.md.

-- Until when something of a history was deleted, by the name of its table. A month
-- that begins before that is not whole, however long the history is kept now.
CREATE TABLE "history_deleted" (
    "history" TEXT NOT NULL,
    "until" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "history_deleted_pkey" PRIMARY KEY ("history")
);
