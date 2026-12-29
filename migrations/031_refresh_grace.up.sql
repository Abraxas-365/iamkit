-- A refresh token presented again shortly after it was used gets the
-- session's current token instead of ending the session. Tokens are stored
-- as hashes, so the current one is derived again from the spent one:
-- successor_salt is what the identity API mixes in (useless without the
-- spent token); OAuth grants derive with the deployment's OAuth secret and
-- only need to know when the token was used. Tokens spent before this
-- migration have neither, so reusing them still ends the session.
ALTER TABLE refresh_tokens ADD COLUMN successor_salt bytea;
ALTER TABLE oauth_requests ADD COLUMN used_at timestamp with time zone;
