-- The role the `eunha-space` admission policy reads the control plane's
-- database with. Run in that database, as its owner. Column by column,
-- because tenant_configuration holds every instance's credentials.
-- Set its password separately: ALTER ROLE discovery_admission PASSWORD '…'.
CREATE ROLE discovery_admission LOGIN;
ALTER ROLE discovery_admission SET default_transaction_read_only = on;
GRANT USAGE ON SCHEMA public TO discovery_admission;
GRANT SELECT (id, domain, lifecycle_state, desired_state) ON tenants TO discovery_admission;
GRANT SELECT (tenant_id, limited_federation_mode) ON tenant_configuration TO discovery_admission;
