-- Which attribute of the identity provider fills each profile attribute of the
-- connection's users: {"department": "<source>"}. Only user schema properties
-- marked x-iamkit-idp are synced, so empty mappings and unmarked schemas change
-- nothing. Environment (social) connections have no organization to own a
-- user's profile and take none.
ALTER TABLE federation_connections
    ADD COLUMN profile_mapping jsonb DEFAULT '{}'::jsonb NOT NULL,
    ADD CONSTRAINT federation_connections_profile_mapping_check
        CHECK (jsonb_typeof(profile_mapping) = 'object' AND (organization_id IS NOT NULL OR profile_mapping = '{}'::jsonb));

ALTER TABLE provisioning_connections
    ADD COLUMN profile_mapping jsonb DEFAULT '{}'::jsonb NOT NULL,
    ADD CONSTRAINT provisioning_connections_profile_mapping_check
        CHECK (jsonb_typeof(profile_mapping) = 'object');
