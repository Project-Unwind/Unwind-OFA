BEGIN;

-- One vault per OFA account.
CREATE TABLE public.ofa_vaults (
    user_id TEXT PRIMARY KEY,

    key_envelope JSONB NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT ofa_vaults_user_fk
        FOREIGN KEY (user_id)
        REFERENCES public.ofa_users(id)
        ON DELETE CASCADE,

    CONSTRAINT ofa_vaults_envelope_object
        CHECK (jsonb_typeof(key_envelope) = 'object'),

    CONSTRAINT ofa_vaults_envelope_version
        CHECK (
            key_envelope->>'version' = '1'
        ),

    CONSTRAINT ofa_vaults_envelope_required_fields
        CHECK (
            key_envelope ? 'kdf'
            AND key_envelope ? 'wrapping'
        )
);

-- Encrypted credential records belonging to a vault.
CREATE TABLE public.ofa_vault_records (
    id UUID PRIMARY KEY,

    user_id TEXT NOT NULL,

    encrypted_record JSONB NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT ofa_vault_records_vault_fk
        FOREIGN KEY (user_id)
        REFERENCES public.ofa_vaults(user_id)
        ON DELETE CASCADE,

    CONSTRAINT ofa_vault_records_payload_object
        CHECK (jsonb_typeof(encrypted_record) = 'object'),

    CONSTRAINT ofa_vault_records_payload_version
        CHECK (
            encrypted_record->>'version' = '1'
        ),

    CONSTRAINT ofa_vault_records_payload_required_fields
        CHECK (
            encrypted_record ? 'algorithm'
            AND encrypted_record ? 'nonce'
            AND encrypted_record ? 'ciphertext'
        )
);

-- Efficiently retrieve a user's records.
CREATE INDEX ofa_vault_records_user_updated_idx
    ON public.ofa_vault_records (
        user_id,
        updated_at DESC
    );

-- Enable Row Level Security.
ALTER TABLE public.ofa_vaults
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.ofa_vault_records
    ENABLE ROW LEVEL SECURITY;

-- No direct client access.
REVOKE ALL ON TABLE public.ofa_vaults
    FROM PUBLIC, anon, authenticated;

REVOKE ALL ON TABLE public.ofa_vault_records
    FROM PUBLIC, anon, authenticated;

-- Only the trusted backend service role accesses these tables.
GRANT SELECT, INSERT, UPDATE, DELETE
    ON TABLE public.ofa_vaults
    TO service_role;

GRANT SELECT, INSERT, UPDATE, DELETE
    ON TABLE public.ofa_vault_records
    TO service_role;

COMMIT;