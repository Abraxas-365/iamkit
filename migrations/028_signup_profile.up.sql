-- Profile attributes a person gives when signing up, held until the email code
-- creates the account; NULL when none were given. Cleared when the sign-up is
-- consumed: the account's own copy is users.profile.
ALTER TABLE signups ADD COLUMN profile jsonb;
