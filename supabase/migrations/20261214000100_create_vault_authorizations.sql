BEGIN;

-- Add a separate ceremony for production Vault authorization.
ALTER TABLE public.ofa_auth_challenges
DROP CONSTRAINT IF EXISTS ofa_auth_challenges_ceremony_check;

ALTER TABLE public.ofa_auth_challenges
ADD CONSTRAINT ofa_auth_challenges_ceremony_check
CHECK (
  ceremony = ANY (
    ARRAY[
      'registration',
      'authentication',
      'recovery',
      'recovery_authentication',
      'recovery_registration',
      'passkey_addition',
      'email_change_authentication',
      'account_deletion_authentication',
      'vault_prf_test',
      'vault_access'
    ]::text[]
  )
);

-- Store only hashed, short-lived authorization tokens.
CREATE TABLE public.ofa_vault_authorizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    token_hash TEXT NOT NULL UNIQUE,

    user_id TEXT NOT NULL
        REFERENCES public.ofa_users(id)
        ON DELETE CASCADE,

    credential_id TEXT NOT NULL,

    scope TEXT NOT NULL
        CHECK (scope IN ('vault_create', 'vault_write')),

    expires_at TIMESTAMPTZ NOT NULL,

    consumed_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT ofa_vault_authorizations_token_hash_check
        CHECK (token_hash ~ '^[a-f0-9]{64}$')
);

CREATE INDEX ofa_vault_authorizations_user_idx
ON public.ofa_vault_authorizations(user_id);

CREATE INDEX ofa_vault_authorizations_expiry_idx
ON public.ofa_vault_authorizations(expires_at);

-- Authorization tokens are accessible only to the backend service role.
ALTER TABLE public.ofa_vault_authorizations
ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.ofa_vault_authorizations
FROM PUBLIC, anon, authenticated;

GRANT ALL ON public.ofa_vault_authorizations
TO service_role;

-- Atomically consume a grant exactly once.
CREATE OR REPLACE FUNCTION public.consume_ofa_vault_authorization(
    p_token_hash TEXT,
    p_user_id TEXT,
    p_credential_id TEXT,
    p_scope TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    consumed_id UUID;
BEGIN
    IF p_token_hash IS NULL
       OR p_token_hash !~ '^[a-f0-9]{64}$'
       OR p_user_id IS NULL
       OR p_credential_id IS NULL
       OR p_scope NOT IN ('vault_create', 'vault_write')
    THEN
        RETURN FALSE;
    END IF;

    UPDATE public.ofa_vault_authorizations
    SET consumed_at = NOW()
    WHERE token_hash = p_token_hash
      AND user_id = p_user_id
      AND credential_id = p_credential_id
      AND scope = p_scope
      AND consumed_at IS NULL
      AND expires_at > NOW()
    RETURNING id INTO consumed_id;

    RETURN consumed_id IS NOT NULL;
END;
$$;

REVOKE ALL ON FUNCTION public.consume_ofa_vault_authorization(
    TEXT, TEXT, TEXT, TEXT
) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.consume_ofa_vault_authorization(
    TEXT, TEXT, TEXT, TEXT
) TO service_role;

COMMIT;