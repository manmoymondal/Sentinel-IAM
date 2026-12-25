-- Stage 3: multi-tenant organizations, members, resource tree and role assignments.
CREATE TABLE organizations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  created_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Audit rows keep their org_id even if the organization is later removed.
ALTER TABLE audit_logs ADD COLUMN org_id UUID;
CREATE INDEX audit_logs_org_id_seq_idx ON audit_logs (org_id, created_at DESC);

-- Organization, Environment and Project form one tenant-scoped tree.
-- Composite foreign keys make it impossible to attach a child to a parent
-- that belongs to a different organization.
CREATE TABLE resources (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  parent_id UUID,
  type TEXT NOT NULL CHECK (type IN ('organization', 'environment', 'project')),
  name TEXT NOT NULL,
  slug TEXT NOT NULL,
  is_production BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  CONSTRAINT resources_parent_same_org_fk
    FOREIGN KEY (org_id, parent_id)
    REFERENCES resources (org_id, id)
    ON DELETE CASCADE
);

CREATE INDEX resources_parent_id_idx ON resources (parent_id);
CREATE INDEX resources_org_id_idx ON resources (org_id);
CREATE UNIQUE INDEX resources_sibling_slug_uidx
  ON resources (org_id, COALESCE(parent_id, '00000000-0000-0000-0000-000000000000'::uuid), slug);

-- Members are tenant-scoped; (org_id, id) is the composite target used by role_assignments.
CREATE TABLE members (
  id UUID NOT NULL DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, id),
  UNIQUE (id),
  UNIQUE (org_id, user_id)
);

CREATE INDEX members_user_id_idx ON members (user_id);

CREATE TABLE role_assignments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  member_id UUID NOT NULL,
  resource_id UUID NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'developer', 'auditor')),
  created_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (org_id, member_id, resource_id, role),
  CONSTRAINT role_assignments_member_same_org_fk
    FOREIGN KEY (org_id, member_id)
    REFERENCES members (org_id, id)
    ON DELETE CASCADE,
  CONSTRAINT role_assignments_resource_same_org_fk
    FOREIGN KEY (org_id, resource_id)
    REFERENCES resources (org_id, id)
    ON DELETE CASCADE
);

CREATE INDEX role_assignments_resource_id_idx ON role_assignments (resource_id);
CREATE INDEX role_assignments_member_id_idx ON role_assignments (member_id);
