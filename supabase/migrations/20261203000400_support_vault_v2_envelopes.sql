BEGIN;

-- Allow both V1 and V2 key envelopes.
ALTER TABLE public.ofa_vaults
DROP CONSTRAINT IF EXISTS ofa_vaults_envelope_version;

ALTER TABLE public.ofa_vaults
ADD CONSTRAINT ofa_vaults_envelope_version
CHECK (
    COALESCE(
        key_envelope->>'version' IN ('1', '2'),
        false
    )
);

-- Validate the required structure for each envelope version.
ALTER TABLE public.ofa_vaults
DROP CONSTRAINT IF EXISTS ofa_vaults_envelope_required_fields;

ALTER TABLE public.ofa_vaults
ADD CONSTRAINT ofa_vaults_envelope_required_fields
CHECK (
    COALESCE(
        (
            key_envelope->>'version' = '1'
            AND key_envelope ? 'kdf'
            AND key_envelope ? 'wrapping'
        )
        OR
        (
            key_envelope->>'version' = '2'
            AND key_envelope ? 'keyId'
            AND jsonb_typeof(key_envelope->'keyId') = 'string'
            AND key_envelope ? 'wraps'
            AND jsonb_typeof(key_envelope->'wraps') = 'array'
            AND CASE
                WHEN jsonb_typeof(key_envelope->'wraps') = 'array'
                THEN jsonb_array_length(key_envelope->'wraps')
                     BETWEEN 1 AND 50
                ELSE false
            END
        ),
        false
    )
);

COMMIT;