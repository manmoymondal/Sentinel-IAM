-- Stage 5: API keys and the gateway service registry.
CREATE TABLE api_keys (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  resource_id UUID,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  scopes TEXT[] NOT NULL DEFAULT '{}',
  created_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ,
  CONSTRAINT api_keys_resource_same_org_fk
    FOREIGN KEY (org_id, resource_id)
    REFERENCES resources (org_id, id)
    ON DELETE SET NULL (resource_id)
);

CREATE INDEX api_keys_org_id_idx ON api_keys (org_id);
CREATE INDEX api_keys_prefix_idx ON api_keys (key_prefix);

-- Only services registered here are reachable through /gateway/:service/*.
CREATE TABLE gateway_services (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  base_url TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO gateway_services (slug, name, base_url)
VALUES ('billing', 'Billing Service', 'http://billing:4001')
ON CONFLICT (slug) DO NOTHING;
