CREATE OR REPLACE FUNCTION public.complete_ofa_vault_prf_test(
  p_challenge_id uuid,
  p_user_id text,
  p_credential_id text,
  p_new_counter bigint
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'pg_temp'
AS $function$
DECLARE
  v_user_id text;
  v_old_counter bigint;
BEGIN
  -- Validate the request.
  IF p_challenge_id IS NULL
    OR p_user_id IS NULL
    OR p_user_id = ''
    OR p_credential_id IS NULL
    OR p_credential_id = ''
    OR p_new_counter IS NULL
    OR p_new_counter < 0
    OR p_new_counter > 9007199254740991
  THEN
    RETURN jsonb_build_object('status', 'invalid_request');
  END IF;

  -- Lock and confirm the account is eligible.
  SELECT id::text
  INTO v_user_id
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

  -- Lock the credential belonging to this account.
  SELECT counter
  INTO v_old_counter
  FROM public.ofa_passkey_credentials
  WHERE credential_id = p_credential_id
    AND user_id = p_user_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'credential_unavailable');
  END IF;

  -- Consume this account-bound, one-time Vault PRF challenge.
  UPDATE public.ofa_auth_challenges
  SET consumed_at = now()
  WHERE id = p_challenge_id
    AND user_id = p_user_id
    AND ceremony = 'vault_prf_test'
    AND consumed_at IS NULL
    AND expires_at > now();

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'invalid_challenge');
  END IF;

  -- Enforce authenticator counter progression where supported.
  IF v_old_counter > 0 AND p_new_counter <= v_old_counter THEN
    RETURN jsonb_build_object('status', 'invalid_counter');
  END IF;

  -- Record the successful WebAuthn assertion.
  UPDATE public.ofa_passkey_credentials
  SET
    counter = p_new_counter,
    last_used_at = now()
  WHERE credential_id = p_credential_id
    AND user_id = p_user_id;

  RETURN jsonb_build_object('status', 'verified');

END;
$function$;

-- Only the API's service role may execute this function.
REVOKE ALL ON FUNCTION public.complete_ofa_vault_prf_test(
  uuid, text, text, bigint
) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.complete_ofa_vault_prf_test(
  uuid, text, text, bigint
) FROM anon, authenticated;

GRANT EXECUTE ON FUNCTION public.complete_ofa_vault_prf_test(
  uuid, text, text, bigint
) TO service_role;