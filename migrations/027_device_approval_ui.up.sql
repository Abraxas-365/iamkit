-- Custom device approval page: where a client's users approve RFC 8628
-- device authorizations. 'hosted' (the default, unchanged behaviour) is
-- IAMKit's /hosted/device; 'custom' is the client's own page at
-- device_verification_uri, which approves through the identity API
-- (POST /identity/v1/device/lookup, the custom sign-in journey and
-- POST /oauth/authorize/complete). A custom client needs no hosted login:
-- the device grant needs one of the two. The URI is kept when the client
-- goes back to hosted (unused), so switching is reversible.
ALTER TABLE oauth_clients
    ADD COLUMN device_ui text DEFAULT 'hosted'::text NOT NULL,
    ADD COLUMN device_verification_uri text DEFAULT ''::text NOT NULL,
    ADD CONSTRAINT oauth_clients_device_ui_check CHECK ((device_ui = ANY (ARRAY['hosted'::text, 'custom'::text]))),
    ADD CONSTRAINT oauth_clients_device_verification_uri_check CHECK ((char_length(device_verification_uri) <= 2048)),
    ADD CONSTRAINT oauth_clients_device_custom_uri_check CHECK (((device_ui = 'hosted'::text) OR (device_verification_uri <> ''::text)));
