BEGIN;

-- Store the requested operation on each production Vault challenge.
ALTER TABLE public.ofa_auth_challenges
ADD COLUMN IF NOT EXISTS vault_scope TEXT;

-- Only production Vault challenges may carry a Vault scope.
ALTER TABLE public.ofa_auth_challenges
ADD CONSTRAINT ofa_auth_challenges_vault_scope_check
CHECK (
    (
        ceremony = 'vault_access'
        AND vault_scope IN ('vault_create', 'vault_write')
    )
    OR
    (
        ceremony <> 'vault_access'
        AND vault_scope IS NULL
    )
);

-- Replace the production completion function with scope binding.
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
    -- Validate request values.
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
       OR p_scope NOT IN ('vault_create', 'vault_write')
    THEN
        RETURN jsonb_build_object('status', 'invalid_request');
    END IF;

    -- Lock and verify account eligibility.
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

    -- Lock the registered credential.
    SELECT counter
    INTO v_old_counter
    FROM public.ofa_passkey_credentials
    WHERE credential_id = p_credential_id
      AND user_id = p_user_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('status', 'credential_unavailable');
    END IF;

    -- Consume only a challenge with the exact requested scope.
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

    -- Enforce authenticator counter progression.
    IF v_old_counter > 0 AND p_new_counter <= v_old_counter THEN
        RETURN jsonb_build_object('status', 'invalid_counter');
    END IF;

    -- Update credential usage information.
    UPDATE public.ofa_passkey_credentials
    SET
        counter = p_new_counter,
        last_used_at = NOW()
    WHERE credential_id = p_credential_id
      AND user_id = p_user_id;

    -- Create a two-minute, single-use authorization grant.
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

COMMIT;