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
SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  v_authorized BOOLEAN;
  v_record JSONB;
  v_key_envelope JSONB;
  v_key_id TEXT;
  v_wrap_matches BOOLEAN;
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

  -- Lock and retrieve this account's Vault envelope.
  SELECT key_envelope
  INTO v_key_envelope
  FROM public.ofa_vaults
  WHERE user_id = p_user_id
  FOR UPDATE;

  IF NOT FOUND OR v_key_envelope IS NULL THEN
    RAISE EXCEPTION 'Vault not found'
      USING ERRCODE = 'P0002';
  END IF;

  -- Bind V2 writes to a registered key-encryption wrap.
  IF v_key_envelope->>'version' = '2' THEN
    v_key_id := v_key_envelope->>'keyId';

    IF v_key_id IS NULL OR BTRIM(v_key_id) = '' THEN
      RAISE EXCEPTION 'Invalid Vault key envelope'
        USING ERRCODE = '22023';
    END IF;

    SELECT EXISTS (
      SELECT 1
      FROM jsonb_array_elements(
        CASE
          WHEN jsonb_typeof(v_key_envelope->'wraps') = 'array'
          THEN v_key_envelope->'wraps'
          ELSE '[]'::JSONB
        END
      ) AS item(value)
      WHERE item.value->>'credentialId' = p_credential_id
        AND item.value->'kdf'->>'info' =
          'unwind-ofa:vault-key:v2:'
          || p_user_id || ':'
          || v_key_id || ':'
          || p_credential_id
    )
    INTO v_wrap_matches;

    IF v_wrap_matches IS DISTINCT FROM TRUE THEN
      RAISE EXCEPTION
        'Authorizing passkey is not registered in this Vault'
        USING ERRCODE = '42501';
    END IF;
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
$function$;

REVOKE ALL ON FUNCTION
  public.create_ofa_vault_record_with_authorization(
    TEXT, TEXT, TEXT, UUID, JSONB
  )
FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION
  public.create_ofa_vault_record_with_authorization(
    TEXT, TEXT, TEXT, UUID, JSONB
  )
TO service_role;