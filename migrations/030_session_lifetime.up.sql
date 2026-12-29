-- How long an environment's user sessions last: without use (each refresh
-- token) and in all, from the sign-in. The defaults are the fixed 24-hour
-- window sessions had before.
ALTER TABLE sign_in_policies
    ADD COLUMN session_idle_ttl_seconds bigint DEFAULT 86400 NOT NULL,
    ADD COLUMN session_max_ttl_seconds bigint DEFAULT 86400 NOT NULL,
    ADD CONSTRAINT sign_in_policies_session_ttl CHECK (session_idle_ttl_seconds > 0 AND session_idle_ttl_seconds <= session_max_ttl_seconds);
