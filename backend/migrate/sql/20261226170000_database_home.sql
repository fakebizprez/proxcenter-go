-- Which database this is, see docs/standby.md. A copy that is played back is another
-- one: "home" has the identifier of the PostgreSQL server and the numbers that the database
-- and this table have there. The server writes it at its start and compares it at the next.
CREATE TABLE "database_home" (
    "only" BOOLEAN NOT NULL DEFAULT true,
    "home" TEXT NOT NULL,

    CONSTRAINT "database_home_pkey" PRIMARY KEY ("only"),
    CONSTRAINT "database_home_only_check" CHECK ("only")
);
