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
      'vault_prf_test'
    ]::text[]
  )
);