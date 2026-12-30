-- Preferred language of a user, a BCP 47 language tag ('' when unknown): the
-- emails and texts IAMKit writes to them, and the OIDC locale claim. The
-- record_changes trigger on users already diffs it into the event history.
ALTER TABLE users ADD COLUMN locale text NOT NULL DEFAULT '';
ALTER TABLE users ADD CONSTRAINT users_locale_check CHECK (char_length(locale) <= 35);

-- Language of an invitation's email, given to the account it creates.
ALTER TABLE invitations ADD COLUMN locale text NOT NULL DEFAULT '';
ALTER TABLE invitations ADD CONSTRAINT invitations_locale_check CHECK (char_length(locale) <= 35);
