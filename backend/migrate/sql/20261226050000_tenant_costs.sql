-- What tenants see of their costs. See docs/tenant-costs.md. All times are in
-- UTC, and a month is a text such as 2026-12.

-- Whether a tenant sees its costs, from which month on, and the note under them.
CREATE TABLE "tenant_cost_settings" (
    "tenant_id" TEXT NOT NULL,
    "shown" BOOLEAN NOT NULL DEFAULT false,
    "since" TEXT,
    "note" TEXT NOT NULL DEFAULT '',
    "updated_at" TIMESTAMP(3) NOT NULL,
    "updated_by" TEXT NOT NULL,

    CONSTRAINT "tenant_cost_settings_pkey" PRIMARY KEY ("tenant_id"),
    CONSTRAINT "tenant_cost_settings_since_check" CHECK ("since" IS NOT NULL OR NOT "shown")
);

ALTER TABLE "tenant_cost_settings" ADD CONSTRAINT "tenant_cost_settings_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- "warned_month" and "warned_level" say what the last letter was about: 80 or 100
-- percent of the budget.
CREATE TABLE "vdc_budgets" (
    "vdc_id" TEXT NOT NULL,
    "amount" DOUBLE PRECISION NOT NULL,
    "currency" TEXT NOT NULL,
    "warned_month" TEXT NOT NULL DEFAULT '',
    "warned_level" INTEGER NOT NULL DEFAULT 0,
    "problem" TEXT NOT NULL DEFAULT '',
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "vdc_budgets_pkey" PRIMARY KEY ("vdc_id")
);

ALTER TABLE "vdc_budgets" ADD CONSTRAINT "vdc_budgets_vdc_id_fkey" FOREIGN KEY ("vdc_id") REFERENCES "vdcs"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- The price of one unit of a meter. An empty "vdc_id" is the general one. There is
-- no foreign key, because the last month of a deleted vDC still needs its price.
-- "monthly" says that the price is for 730 hours.
CREATE TABLE "meter_prices" (
    "meter" TEXT NOT NULL,
    "vdc_id" TEXT NOT NULL DEFAULT '',
    "price" DOUBLE PRECISION NOT NULL,
    "monthly" BOOLEAN NOT NULL,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "meter_prices_pkey" PRIMARY KEY ("meter", "vdc_id")
);

-- How much of a meter was held in an hour, in units for an hour, with the names as
-- they were.
CREATE TABLE "meter_hours" (
    "hour" TIMESTAMP(3) NOT NULL,
    "meter" TEXT NOT NULL,
    "vdc_id" TEXT NOT NULL,
    "item" TEXT NOT NULL,
    "amount" DOUBLE PRECISION NOT NULL,
    "item_name" TEXT NOT NULL,
    "vdc_name" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "tenant_name" TEXT NOT NULL,
    "connection_id" TEXT NOT NULL,
    "pve_pool_name" TEXT NOT NULL,

    CONSTRAINT "meter_hours_pkey" PRIMARY KEY ("hour", "meter", "vdc_id", "item")
);

CREATE INDEX "meter_hours_vdc_id_hour_idx" ON "meter_hours"("vdc_id", "hour");

-- A month that is over, as its tenant sees it from then on. "total" is empty when
-- nothing had a price. "lines" are those of each day.
CREATE TABLE "cost_months" (
    "vdc_id" TEXT NOT NULL,
    "month" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "vdc_name" TEXT NOT NULL,
    "currency" TEXT NOT NULL,
    "total" DOUBLE PRECISION,
    "lines" JSONB NOT NULL,
    "closed_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "cost_months_pkey" PRIMARY KEY ("vdc_id", "month")
);

CREATE INDEX "cost_months_tenant_id_month_idx" ON "cost_months"("tenant_id", "month");

ALTER TABLE "cost_months" ADD CONSTRAINT "cost_months_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE CASCADE ON UPDATE CASCADE;
