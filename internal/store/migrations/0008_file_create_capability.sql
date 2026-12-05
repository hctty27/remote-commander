ALTER TABLE account_device_capabilities DROP CONSTRAINT account_device_capabilities_capability_check;
ALTER TABLE account_device_capabilities ADD CONSTRAINT account_device_capabilities_capability_check CHECK (capability IN ('runtime:read','catalog:read','file:read','tree:read','file:create'));
