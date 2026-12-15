BEGIN;

-- 1. Add vault_read to the authorization scope constraint.
ALTER TABLE public.ofa_vault_authorizations
DROP CONSTRAINT ofa_vault_authorizations_scope_check;

ALTER TABLE public.ofa_vault_authorizations
ADD CONSTRAINT ofa_vault_authorizations_scope_check
CHECK (scope IN ('vault_create', 'vault_write', 'vault_read'));

-- 2. Add vault_read to the challenge scope constraint.
ALTER TABLE public.ofa_auth_challenges
DROP CONSTRAINT ofa_auth_challenges_vault_scope_check;

ALTER TABLE public.ofa_auth_challenges
ADD CONSTRAINT ofa_auth_challenges_vault_scope_check
CHECK (
    (
        ceremony = 'vault_access'
        AND vault_scope IN ('vault_create', 'vault_write', 'vault_read')
    )
    OR
    (
        ceremony <> 'vault_access'
        AND vault_scope IS NULL
    )
);

-- 3. Update the one-time authorization consumption function.
CREATE OR REPLACE FUNCTION public.consume_ofa_vault_authorization(
    p_token_hash TEXT,
    p_user_id TEXT,
    p_credential_id TEXT,
    p_scope TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
    consumed_id UUID;
BEGIN
    IF p_token_hash IS NULL
       OR p_token_hash !~ '^[a-f0-9]{64}$'
       OR p_user_id IS NULL
       OR p_user_id = ''
       OR p_credential_id IS NULL
       OR p_credential_id = ''
       OR p_scope IS NULL
       OR p_scope NOT IN ('vault_create', 'vault_write', 'vault_read')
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
$function$;

REVOKE ALL ON FUNCTION public.consume_ofa_vault_authorization(
    TEXT, TEXT, TEXT, TEXT
) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.consume_ofa_vault_authorization(
    TEXT, TEXT, TEXT, TEXT
) TO service_role;

-- 4. Update challenge completion while preserving existing security checks.
CREATE OR REPLACE FUNCTION public.complete_ofa_vault_access(
    p_challenge_id UUID,
    p_user_id TEXT,
    p_credential_id TEXT,
    p_new_counter BIGINT,
    p_token_hash TEXT,
    p_scope TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'pg_temp'
AS $function$
DECLARE
    v_old_counter BIGINT;
    v_authorization_id UUID;
    v_expires_at TIMESTAMPTZ;
BEGIN
    IF p_challenge_id IS NULL
       OR p_user_id IS NULL
       OR p_user_id = ''
       OR p_credential_id IS NULL
       OR p_credential_id = ''
       OR p_new_counter IS NULL
       OR p_new_counter < 0
       OR p_new_counter > 9007199254740991
       OR p_token_hash IS NULL
       OR p_token_hash !~ '^[a-f0-9]{64}$'
       OR p_scope IS NULL
       OR p_scope NOT IN ('vault_create', 'vault_write', 'vault_read')
    THEN
        RETURN jsonb_build_object('status', 'invalid_request');
    END IF;

    PERFORM 1
    FROM public.ofa_users
    WHERE id::text = p_user_id
      AND registration_completed_at IS NOT NULL
      AND disabled_at IS NULL
      AND email_verified_at IS NOT NULL
      AND emergency_locked_at IS NULL
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('status', 'account_unavailable');
    END IF;

    SELECT counter
    INTO v_old_counter
    FROM public.ofa_passkey_credentials
    WHERE credential_id = p_credential_id
      AND user_id = p_user_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('status', 'credential_unavailable');
    END IF;

    UPDATE public.ofa_auth_challenges
    SET consumed_at = NOW()
    WHERE id = p_challenge_id
      AND user_id = p_user_id
      AND ceremony = 'vault_access'
      AND vault_scope = p_scope
      AND consumed_at IS NULL
      AND expires_at > NOW();

    IF NOT FOUND THEN
        RETURN jsonb_build_object('status', 'invalid_challenge');
    END IF;

    IF v_old_counter > 0 AND p_new_counter <= v_old_counter THEN
        RETURN jsonb_build_object('status', 'invalid_counter');
    END IF;

    UPDATE public.ofa_passkey_credentials
    SET
        counter = p_new_counter,
        last_used_at = NOW()
    WHERE credential_id = p_credential_id
      AND user_id = p_user_id;

    v_expires_at := NOW() + INTERVAL '2 minutes';

    INSERT INTO public.ofa_vault_authorizations (
        token_hash,
        user_id,
        credential_id,
        scope,
        expires_at
    )
    VALUES (
        p_token_hash,
        p_user_id,
        p_credential_id,
        p_scope,
        v_expires_at
    )
    RETURNING id INTO v_authorization_id;

    RETURN jsonb_build_object(
        'status', 'authorized',
        'authorization_id', v_authorization_id,
        'expires_at', v_expires_at
    );

EXCEPTION
    WHEN unique_violation THEN
        RETURN jsonb_build_object('status', 'duplicate_token');
END;
$function$;

REVOKE ALL ON FUNCTION public.complete_ofa_vault_access(
    UUID, TEXT, TEXT, BIGINT, TEXT, TEXT
) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.complete_ofa_vault_access(
    UUID, TEXT, TEXT, BIGINT, TEXT, TEXT
) TO service_role;

-- 5. Atomically consume a read grant and return encrypted records.
CREATE OR REPLACE FUNCTION public.read_ofa_vault_records_with_authorization(
    p_token_hash TEXT,
    p_user_id TEXT,
    p_credential_id TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
    v_authorization_id UUID;
    v_records JSONB;
    v_total BIGINT;
BEGIN
    IF p_token_hash IS NULL
       OR p_token_hash !~ '^[a-f0-9]{64}$'
       OR p_user_id IS NULL
       OR p_user_id = ''
       OR p_credential_id IS NULL
       OR p_credential_id = ''
    THEN
        RETURN jsonb_build_object('status', 'invalid_request');
    END IF;

    UPDATE public.ofa_vault_authorizations
    SET consumed_at = NOW()
    WHERE token_hash = p_token_hash
      AND user_id = p_user_id
      AND credential_id = p_credential_id
      AND scope = 'vault_read'
      AND consumed_at IS NULL
      AND expires_at > NOW()
    RETURNING id INTO v_authorization_id;

    IF v_authorization_id IS NULL THEN
        RETURN jsonb_build_object('status', 'unauthorized');
    END IF;

        -- Count every record, not just the first 100.
    SELECT COUNT(*)
    INTO v_total
    FROM public.ofa_vault_records
    WHERE user_id = p_user_id;

    -- Return at most 100 encrypted records.
    SELECT COALESCE(
        jsonb_agg(
            jsonb_build_object(
                'id', records.id,
                'encrypted_record', records.encrypted_record,
                'created_at', records.created_at,
                'updated_at', records.updated_at
            )
            ORDER BY records.updated_at DESC
        ),
        '[]'::jsonb
    )
    INTO v_records
    FROM (
        SELECT
            id,
            encrypted_record,
            created_at,
            updated_at
        FROM public.ofa_vault_records
        WHERE user_id = p_user_id
        ORDER BY updated_at DESC
        LIMIT 100
    ) AS records;

    RETURN jsonb_build_object(
        'status', 'authorized',
        'records', v_records,
        'total', v_total,
        'has_more', v_total > jsonb_array_length(v_records)
    );
END;
$function$;

REVOKE ALL ON FUNCTION public.read_ofa_vault_records_with_authorization(
    TEXT, TEXT, TEXT
) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.read_ofa_vault_records_with_authorization(
    TEXT, TEXT, TEXT
) TO service_role;

COMMIT;