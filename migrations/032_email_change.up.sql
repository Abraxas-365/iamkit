-- Self-service email change (POST /identity/v1/me/email), off by default.
ALTER TABLE sign_in_policies ADD COLUMN allow_email_change boolean DEFAULT false NOT NULL;

-- The address a user asked to change to, with the hashed code sent there and
-- the counters that limit sends and guesses. One per user: asking for another
-- address replaces it but keeps the sending counters.
CREATE TABLE email_changes (
    user_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    email text NOT NULL,
    code_hash bytea,
    expires_at timestamp with time zone,
    sent_at timestamp with time zone NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    codes_sent integer DEFAULT 0 NOT NULL,
    codes_window timestamp with time zone NOT NULL,
    CONSTRAINT email_changes_email_check CHECK ((email = lower(TRIM(BOTH FROM email)))),
    CONSTRAINT email_changes_pkey PRIMARY KEY (user_id),
    CONSTRAINT email_changes_user_id_environment_id_fkey FOREIGN KEY (user_id, environment_id) REFERENCES users(id, environment_id) ON DELETE CASCADE
);
CREATE TRIGGER email_changes_human BEFORE INSERT ON email_changes
  FOR EACH ROW
  EXECUTE FUNCTION refuse_machine_user();

-- A user who changes their own email keeps the session that did it: both
-- triggers skip an email change made while the transaction-local setting
-- iamkit.email_change is 'on' (authpg Transaction.ChangeOwnEmail, which ends
-- the other sessions and spends the codes itself). Any other email change
-- (a directory, a provider) still ends every session.
DROP TRIGGER challenges_changed ON users;
CREATE TRIGGER challenges_changed AFTER UPDATE ON users
  FOR EACH ROW WHEN (
    old.active IS DISTINCT FROM new.active
    OR (old.email IS DISTINCT FROM new.email
        AND coalesce(current_setting('iamkit.email_change', true), '') <> 'on')
    OR (old.password_hash IS DISTINCT FROM new.password_hash
        AND coalesce(current_setting('iamkit.password_rehash', true), '') <> 'on'))
  EXECUTE FUNCTION invalidate_identity_challenges();

DROP TRIGGER user_changed ON users;
CREATE TRIGGER user_changed AFTER UPDATE ON users
  FOR EACH ROW WHEN (
    old.active IS DISTINCT FROM new.active
    OR (old.email IS DISTINCT FROM new.email
        AND coalesce(current_setting('iamkit.email_change', true), '') <> 'on')
    OR (old.password_hash IS DISTINCT FROM new.password_hash
        AND coalesce(current_setting('iamkit.password_rehash', true), '') <> 'on'))
  EXECUTE FUNCTION invalidate_identity_sessions();

-- user.email_changed belongs to the security trail (event.SecurityTypes). The
-- type is new, so there are no events to reclassify.
CREATE OR REPLACE FUNCTION event_retention_class(t text) RETURNS text
    LANGUAGE sql IMMUTABLE
    AS $$
  SELECT CASE
    WHEN split_part(t, '.', 1) IN ('session', 'sign_in', 'login', 'risk', 'impersonation', 'token', 'device', 'oauth_client', 'oauth_consent', 'api_key', 'mfa', 'identity', 'signing_key', 'saml')
      OR t IN ('user.locked', 'user.unlocked', 'user.password_changed', 'user.password_change_required', 'user.sessions_revoked', 'user.email_changed')
    THEN 'security'
    ELSE 'default'
  END
$$;

-- The notice to the previous address is a new email purpose.
ALTER TABLE email_templates DROP CONSTRAINT email_templates_purpose_check;
ALTER TABLE email_templates ADD CONSTRAINT email_templates_purpose_check CHECK ((purpose = ANY (ARRAY['login'::text, 'password_reset'::text, 'email_verification'::text, 'invitation'::text, 'test'::text, 'mfa'::text, 'security_alert'::text, 'email_changed'::text, 'waitlist_joined'::text, 'waitlist_approved'::text, 'waitlist_rejected'::text])));
ALTER TABLE delivery_activity
    DROP CONSTRAINT delivery_activity_purpose_check,
    DROP CONSTRAINT delivery_activity_failure_purpose_check,
    ADD CONSTRAINT delivery_activity_purpose_check CHECK ((purpose = ANY (ARRAY['login'::text, 'password_reset'::text, 'email_verification'::text, 'invitation'::text, 'test'::text, 'mfa'::text, 'phone_verification'::text, 'security_alert'::text, 'email_changed'::text, 'waitlist_joined'::text, 'waitlist_approved'::text, 'waitlist_rejected'::text]))),
    ADD CONSTRAINT delivery_activity_failure_purpose_check CHECK ((failure_purpose = ANY (ARRAY['login'::text, 'password_reset'::text, 'email_verification'::text, 'invitation'::text, 'test'::text, 'mfa'::text, 'phone_verification'::text, 'security_alert'::text, 'email_changed'::text, 'waitlist_joined'::text, 'waitlist_approved'::text, 'waitlist_rejected'::text])));
