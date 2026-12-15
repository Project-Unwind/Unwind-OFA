-- Unwind OFA
-- Atomically consume Vault authorization and perform protected writes.
--
-- Both operations execute in one PostgreSQL transaction.
-- If the insert fails, authorization consumption is rolled back.

BEGIN;

-- ============================================================
-- 1. Create Vault with one-time passkey authorization
-- ============================================================

CREATE OR REPLACE FUNCTION public.create_ofa_vault_with_authorization(
  p_token_hash TEXT,
  p_user_id TEXT,
  p_credential_id TEXT,
  p_key_envelope JSONB
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_authorized BOOLEAN;
  v_created_at TIMESTAMPTZ;
  v_updated_at TIMESTAMPTZ;
BEGIN
  -- Validate authorization and encrypted envelope.
  IF p_token_hash IS NULL
     OR p_token_hash !~ '^[0-9a-f]{64}$'
     OR p_user_id IS NULL
     OR BTRIM(p_user_id) = ''
     OR p_credential_id IS NULL
     OR BTRIM(p_credential_id) = ''
     OR p_key_envelope IS NULL
     OR jsonb_typeof(p_key_envelope) <> 'object'
  THEN
    RAISE EXCEPTION 'Invalid Vault authorization or payload'
      USING ERRCODE = '22023';
  END IF;

  -- Consume the one-time authorization.
  SELECT public.consume_ofa_vault_authorization(
    p_token_hash,
    p_user_id,
    p_credential_id,
    'vault_create'
  )
  INTO v_authorized;

  IF v_authorized IS DISTINCT FROM TRUE THEN
    RAISE EXCEPTION
      'Vault authorization is invalid, expired, or already used'
      USING ERRCODE = '42501';
  END IF;

  -- Insert the Vault in the same transaction.
  INSERT INTO public.ofa_vaults (
    user_id,
    key_envelope
  )
  VALUES (
    p_user_id,
    p_key_envelope
  )
  RETURNING created_at, updated_at
  INTO v_created_at, v_updated_at;

  RETURN jsonb_build_object(
    'created_at', v_created_at,
    'updated_at', v_updated_at
  );
END;
$$;


-- ============================================================
-- 2. Create encrypted Vault record with one-time authorization
-- ============================================================

CREATE OR REPLACE FUNCTION public.create_ofa_vault_record_with_authorization(
  p_token_hash TEXT,
  p_user_id TEXT,
  p_credential_id TEXT,
  p_record_id UUID,
  p_encrypted_record JSONB
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_authorized BOOLEAN;
  v_record JSONB;
BEGIN
  -- Validate authorization and encrypted record.
  IF p_token_hash IS NULL
     OR p_token_hash !~ '^[0-9a-f]{64}$'
     OR p_user_id IS NULL
     OR BTRIM(p_user_id) = ''
     OR p_credential_id IS NULL
     OR BTRIM(p_credential_id) = ''
     OR p_record_id IS NULL
     OR p_encrypted_record IS NULL
     OR jsonb_typeof(p_encrypted_record) <> 'object'
  THEN
    RAISE EXCEPTION 'Invalid Vault authorization or payload'
      USING ERRCODE = '22023';
  END IF;

  -- Consume the one-time authorization.
  SELECT public.consume_ofa_vault_authorization(
    p_token_hash,
    p_user_id,
    p_credential_id,
    'vault_write'
  )
  INTO v_authorized;

  IF v_authorized IS DISTINCT FROM TRUE THEN
    RAISE EXCEPTION
      'Vault authorization is invalid, expired, or already used'
      USING ERRCODE = '42501';
  END IF;

  -- Insert the encrypted record in the same transaction.
  INSERT INTO public.ofa_vault_records (
    id,
    user_id,
    encrypted_record
  )
  VALUES (
    p_record_id,
    p_user_id,
    p_encrypted_record
  )
  RETURNING jsonb_build_object(
    'id', id,
    'encrypted_record', encrypted_record,
    'created_at', created_at,
    'updated_at', updated_at
  )
  INTO v_record;

  RETURN v_record;
END;
$$;


-- ============================================================
-- 3. Restrict function execution
-- ============================================================

REVOKE ALL ON FUNCTION public.create_ofa_vault_with_authorization(
  TEXT, TEXT, TEXT, JSONB
) FROM PUBLIC, anon, authenticated;

REVOKE ALL ON FUNCTION public.create_ofa_vault_record_with_authorization(
  TEXT, TEXT, TEXT, UUID, JSONB
) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.create_ofa_vault_with_authorization(
  TEXT, TEXT, TEXT, JSONB
) TO service_role;

GRANT EXECUTE ON FUNCTION public.create_ofa_vault_record_with_authorization(
  TEXT, TEXT, TEXT, UUID, JSONB
) TO service_role;

COMMIT;