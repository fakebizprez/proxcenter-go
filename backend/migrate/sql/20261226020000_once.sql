-- Requests with an Idempotency-Key, so that one that is sent again does not run
-- again. See docs/safe-retries.md. "id" is a hash of the caller and the key.
-- "beat" says when the process that works on it last said so.
CREATE TABLE "once_requests" (
    "id" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "route" TEXT NOT NULL,
    "request_mac" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "made" JSONB NOT NULL,
    "status" INTEGER,
    "answer_enc" TEXT,
    "problem" TEXT,
    "holder" TEXT NOT NULL,
    "beat" TIMESTAMP(3) NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL,
    "expires_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "once_requests_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "once_requests_expires_at_idx" ON "once_requests"("expires_at");
