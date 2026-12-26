-- What AI agents may do with an API token, see docs/mcp.md. A token has a row
-- only when somebody changed the setting. Without one it makes no changes.
CREATE TABLE "api_token_mcp" (
    "token_id" TEXT NOT NULL,
    "changes" BOOLEAN NOT NULL,
    "ask" TEXT NOT NULL,

    CONSTRAINT "api_token_mcp_pkey" PRIMARY KEY ("token_id"),
    CONSTRAINT "api_token_mcp_token_id_fkey" FOREIGN KEY ("token_id") REFERENCES "api_tokens"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "api_token_mcp_ask_check" CHECK ("ask" IN ('dangerous', 'every'))
);
