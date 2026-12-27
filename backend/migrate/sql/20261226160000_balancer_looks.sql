-- When somebody last asked the machines of a balancer how the targets are, see
-- docs/load-balancers.md. It is stored before the look, and checked_at after it, so that
-- many who ask at once make one look.
ALTER TABLE "balancers" ADD COLUMN "asked_at" TIMESTAMP(3);
