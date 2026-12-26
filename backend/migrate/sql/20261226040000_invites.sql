-- Invitations and links for a new password, written by the Go server. See
-- docs/invites.md. All times are in UTC. Of a token only the SHA-256 is here.
-- role_print says what the role gave when it was promised. token_hash is gone
-- when the invitation ends. outcome is accepted, revoked or expired, the last
-- when another one took its place. inviter_id and user_id have no foreign key:
-- the row still says who it was when the account is gone.
CREATE TABLE "invites" (
    "id" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "role_id" TEXT NOT NULL,
    "role_name" TEXT NOT NULL,
    "role_print" TEXT NOT NULL,
    "scope_type" TEXT NOT NULL,
    "scope_target" TEXT NOT NULL DEFAULT '',
    "inviter_id" TEXT NOT NULL,
    "inviter_email" TEXT NOT NULL,
    "inviter_tenant" TEXT NOT NULL,
    "token_hash" TEXT,
    "by_hand" BOOLEAN NOT NULL DEFAULT false,
    "created_at" TIMESTAMP(3) NOT NULL,
    "sent_at" TIMESTAMP(3),
    "expires_at" TIMESTAMP(3) NOT NULL,
    "ended_at" TIMESTAMP(3),
    "outcome" TEXT,
    "user_id" TEXT,
    "problem" TEXT NOT NULL DEFAULT '',

    CONSTRAINT "invites_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "invites_token_hash_key" ON "invites"("token_hash");

-- One open invitation for each tenant and address.
CREATE UNIQUE INDEX "invites_open_key" ON "invites"("tenant_id", "email") WHERE "ended_at" IS NULL;

-- One link for each user. password_print is the SHA-256 of the stored hash of
-- the password, which has a salt of its own.
CREATE TABLE "password_resets" (
    "user_id" TEXT NOT NULL,
    "token_hash" TEXT NOT NULL,
    "password_print" TEXT NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL,
    "expires_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "password_resets_pkey" PRIMARY KEY ("user_id")
);

CREATE UNIQUE INDEX "password_resets_token_hash_key" ON "password_resets"("token_hash");

-- Which passwords people set themselves. A row whose print does not fit the
-- password of now says nothing. mailed says that it was set with the link of a
-- letter, or by somebody who knew one that was: so they have the mailbox.
CREATE TABLE "own_passwords" (
    "user_id" TEXT NOT NULL,
    "password_print" TEXT NOT NULL,
    "set_at" TIMESTAMP(3) NOT NULL,
    "mailed" BOOLEAN NOT NULL,

    CONSTRAINT "own_passwords_pkey" PRIMARY KEY ("user_id")
);

ALTER TABLE "invites" ADD CONSTRAINT "invites_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "password_resets" ADD CONSTRAINT "password_resets_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "own_passwords" ADD CONSTRAINT "own_passwords_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;
