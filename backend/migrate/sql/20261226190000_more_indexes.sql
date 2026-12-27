-- For what the list of vDCs, the jobs and deletions look for. The index that databases has
-- for its vDC leaves out the deleted ones.
CREATE INDEX "databases_vdc_id_idx" ON "databases"("vdc_id");
CREATE INDEX "public_ips_given_back_at_idx" ON "public_ips"("given_back_at") WHERE NOT "busy";
CREATE INDEX "dns_links_server_id_idx" ON "dns_links"("server_id");
