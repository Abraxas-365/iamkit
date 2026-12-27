-- The latest delivery attempt and failure of an environment accept every
-- purpose IAMKit sends: security alerts and the waitlist emails were refused,
-- so their deliveries never reached the delivery status.
ALTER TABLE delivery_activity
    DROP CONSTRAINT delivery_activity_purpose_check,
    DROP CONSTRAINT delivery_activity_failure_purpose_check,
    ADD CONSTRAINT delivery_activity_purpose_check CHECK ((purpose = ANY (ARRAY['login'::text, 'password_reset'::text, 'email_verification'::text, 'invitation'::text, 'test'::text, 'mfa'::text, 'phone_verification'::text, 'security_alert'::text, 'waitlist_joined'::text, 'waitlist_approved'::text, 'waitlist_rejected'::text]))),
    ADD CONSTRAINT delivery_activity_failure_purpose_check CHECK ((failure_purpose = ANY (ARRAY['login'::text, 'password_reset'::text, 'email_verification'::text, 'invitation'::text, 'test'::text, 'mfa'::text, 'phone_verification'::text, 'security_alert'::text, 'waitlist_joined'::text, 'waitlist_approved'::text, 'waitlist_rejected'::text])));
