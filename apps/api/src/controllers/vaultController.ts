import type { Request, Response } from 'express';
import { createHash } from 'node:crypto';
import { z } from 'zod';

import { supabase } from '../config/supabase';

/**
 * The Vault API accepts only the cryptographic profile
 * currently implemented by the browser crypto module.
 */

const base64UrlPattern = /^[A-Za-z0-9_-]+$/;

const authorizationTokenSchema = z.string()
  .regex(/^[A-Za-z0-9_-]{43}$/);

const credentialIdSchema = z.string()
  .min(1)
  .max(1024)
  .regex(base64UrlPattern);

/**
 * V1 envelope: retained for backward compatibility.
 */
const keyEnvelopeV1Schema = z.object({
  version: z.literal(1),

  kdf: z.object({
    algorithm: z.literal('argon2id'),
    version: z.literal(1),
    memorySize: z.literal(65536),
    iterations: z.literal(3),
    parallelism: z.literal(1),
    hashLength: z.literal(32),
    salt: z.string()
      .regex(base64UrlPattern)
      .length(22),
  }).strict(),

  wrapping: z.object({
    algorithm: z.literal('AES-256-GCM'),
    nonce: z.string()
      .regex(base64UrlPattern)
      .length(16),
    ciphertext: z.string()
      .regex(base64UrlPattern)
      .length(64),
  }).strict(),
}).strict();

/**
 * V2: one independent key wrap per registered passkey.
 */
const vaultPasskeyWrapV2Schema = z.object({
  credentialId: credentialIdSchema,

  kdf: z.object({
    algorithm: z.literal('HKDF-SHA-256'),
    salt: z.string()
      .regex(base64UrlPattern)
      .length(43),
    info: z.string()
      .min(1)
      .max(1400),
  }).strict(),

  wrapping: z.object({
    algorithm: z.literal('AES-256-GCM'),
    nonce: z.string()
      .regex(base64UrlPattern)
      .length(16),
    ciphertext: z.string()
      .regex(base64UrlPattern)
      .length(64),
  }).strict(),
}).strict();

/**
 * V2 envelope with strict context and duplicate validation.
 */
const keyEnvelopeV2Schema = z.object({
  version: z.literal(2),

  keyId: z.string()
    .regex(base64UrlPattern)
    .length(22),

  wraps: z.array(vaultPasskeyWrapV2Schema)
    .min(1)
    .max(50),
}).strict().superRefine((envelope, ctx) => {
  const credentialIds = new Set<string>();

  for (const [index, wrap] of envelope.wraps.entries()) {
    if (credentialIds.has(wrap.credentialId)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['wraps', index, 'credentialId'],
        message: 'Duplicate passkey credential ID.',
      });
    }

    credentialIds.add(wrap.credentialId);
  }
});

/**
 * Accept either the legacy V1 envelope or the new V2 envelope.
 */
const keyEnvelopeSchema = z.discriminatedUnion('version', [
  keyEnvelopeV1Schema,
  keyEnvelopeV2Schema,
]);

const createVaultSchema = z.object({
  keyEnvelope: keyEnvelopeSchema,
  authorizationToken: authorizationTokenSchema,
  credentialId: credentialIdSchema,
}).strict();

const encryptedVaultRecordSchema = z.object({
  version: z.literal(1),
  algorithm: z.literal('AES-256-GCM'),
  nonce: z.string()
    .regex(base64UrlPattern)
    .length(16),
  ciphertext: z.string()
    .regex(base64UrlPattern)
    .min(22)
    .max(18000),
}).strict();

const createVaultRecordSchema = z.object({
  id: z.string().uuid(),
  encryptedRecord: encryptedVaultRecordSchema,
  authorizationToken: authorizationTokenSchema,
  credentialId: credentialIdSchema,
}).strict();

/**
 * Authenticate requests using the existing OFA session.
 */
function getAuthenticatedUserId(
  req: Request,
  res: Response
): string | null {
  const userId = req.authUserId;

  if (!userId) {
    res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });

    return null;
  }

  return userId;
}

/**
 * Hash the one-time authorization token.
 *
 * The raw token is never sent to the database.
 */
function hashVaultAuthorizationToken(token: string): string {
  return createHash('sha256')
    .update(token)
    .digest('hex');
}

/**
 * Validate that a V2 envelope belongs to the authenticated account.
 */
function hasValidAccountContext(
  envelope: z.infer<typeof keyEnvelopeSchema>,
  userId: string
): boolean {
  if (envelope.version === 1) {
    return true;
  }

  return envelope.wraps.every((wrap) => {
    const expectedInfo =
      `unwind-ofa:vault-key:v2:${userId}:${envelope.keyId}:${wrap.credentialId}`;

    return wrap.kdf.info === expectedInfo;
  });
}

/**
 * Map known PostgreSQL errors to safe API responses.
 */
function handleVaultWriteError(
  error: { code?: string; message?: string },
  res: Response,
  operation: 'create' | 'record'
): void {
  if (error.code === '42501') {
    res.status(403).json({
      success: false,
      message: 'Vault authorization is invalid, expired, or already used.',
    });
    return;
  }

  if (error.code === '23505') {
    res.status(409).json({
      success: false,
      message: operation === 'create'
        ? 'A vault already exists for this account.'
        : 'A vault record with this ID already exists.',
    });
    return;
  }

  if (error.code === '23503') {
    res.status(409).json({
      success: false,
      message: 'Create your vault before saving records.',
    });
    return;
  }

  if (error.code === '22023') {
    res.status(400).json({
      success: false,
      message: 'Invalid Vault authorization or encrypted payload.',
    });
    return;
  }

  console.error('Vault database operation failed:', {
    message: error.message,
    code: error.code,
    operation,
  });

  res.status(503).json({
    success: false,
    message: operation === 'create'
      ? 'Unable to create your vault right now.'
      : 'Unable to save your vault record right now.',
  });
}

/**
 * Create a vault for the authenticated OFA account.
 *
 * Authorization consumption and Vault insertion happen
 * atomically inside one PostgreSQL function.
 */
export async function createVault(
  req: Request,
  res: Response
): Promise<void> {
  const userId = getAuthenticatedUserId(req, res);

  if (!userId) return;

  const result = createVaultSchema.safeParse(req.body);

  if (!result.success) {
    res.status(400).json({
      success: false,
      message: 'Invalid vault encryption envelope or authorization.',
    });
    return;
  }

  const {
    keyEnvelope,
    authorizationToken,
    credentialId,
  } = result.data;

    if (!hasValidAccountContext(keyEnvelope, userId)) {
    res.status(400).json({
      success: false,
      message: 'Invalid vault account encryption context.',
    });
    return;
  }

  if (
    keyEnvelope.version === 2 &&
    !keyEnvelope.wraps.some(
      (wrap) => wrap.credentialId === credentialId
    )
  ) {
    res.status(400).json({
      success: false,
      message: 'The authorizing passkey is not registered in this Vault envelope.',
    });
    return;
  }

  const tokenHash = hashVaultAuthorizationToken(
    authorizationToken
  );

  try {
    const { data, error } = await supabase.rpc(
      'create_ofa_vault_with_authorization',
      {
        p_token_hash: tokenHash,
        p_user_id: userId,
        p_credential_id: credentialId,
        p_key_envelope: keyEnvelope,
      }
    );

    if (error) {
      handleVaultWriteError(error, res, 'create');
      return;
    }

    if (
      !data ||
      typeof data !== 'object' ||
      !('created_at' in data) ||
      !('updated_at' in data)
    ) {
      console.error('Vault creation RPC returned an invalid response.');

      res.status(503).json({
        success: false,
        message: 'Unable to verify Vault creation.',
      });
      return;
    }

    const timestamps = data as {
      created_at: string;
      updated_at: string;
    };

    res.status(201).json({
      success: true,
      vault: {
        keyEnvelope,
        createdAt: timestamps.created_at,
        updatedAt: timestamps.updated_at,
      },
    });
  } catch (error) {
    console.error('Vault creation RPC error:', error);

    res.status(503).json({
      success: false,
      message: 'Unable to create your vault right now.',
    });
  }
}

/**
 * Retrieve the authenticated user's encrypted vault envelope.
 */
export async function getVault(
  req: Request,
  res: Response
): Promise<void> {
  const userId = getAuthenticatedUserId(req, res);

  if (!userId) return;

  try {
    const { data, error } = await supabase
      .from('ofa_vaults')
      .select('key_envelope, created_at, updated_at')
      .eq('user_id', userId)
      .maybeSingle();

    if (error) {
      console.error('Vault retrieval failed:', {
        message: error.message,
        code: error.code,
      });

      res.status(503).json({
        success: false,
        message: 'Unable to retrieve your vault right now.',
      });

      return;
    }

    if (!data) {
      res.status(404).json({
        success: false,
        message: 'No vault exists for this account.',
      });

      return;
    }

    const storedEnvelope = keyEnvelopeSchema.safeParse(
      data.key_envelope
    );

    if (
      !storedEnvelope.success ||
      !hasValidAccountContext(storedEnvelope.data, userId)
    ) {
      console.error('Stored vault envelope validation failed.');

      res.status(503).json({
        success: false,
        message: 'Unable to validate your vault encryption data.',
      });

      return;
    }

    res.status(200).json({
      success: true,
      vault: {
        keyEnvelope: storedEnvelope.data,
        createdAt: data.created_at,
        updatedAt: data.updated_at,
      },
    });
  } catch (error) {
    console.error('Vault retrieval error:', error);

    res.status(503).json({
      success: false,
      message: 'Unable to retrieve your vault right now.',
    });
  }
}

/**
 * Save an encrypted credential record.
 *
 * The record UUID is generated by the browser and is also
 * used as the AES-GCM additional authenticated data context.
 *
 * Authorization consumption and record insertion happen
 * atomically inside one PostgreSQL function.
 */
export async function createVaultRecord(
  req: Request,
  res: Response
): Promise<void> {
  const userId = getAuthenticatedUserId(req, res);

  if (!userId) return;

  const result = createVaultRecordSchema.safeParse(req.body);

  if (!result.success) {
    res.status(400).json({
      success: false,
      message: 'Invalid encrypted vault record or authorization.',
    });

    return;
  }

  const {
    id,
    encryptedRecord,
    authorizationToken,
    credentialId,
  } = result.data;

  const tokenHash = hashVaultAuthorizationToken(
    authorizationToken
  );

  try {
    const { data, error } = await supabase.rpc(
      'create_ofa_vault_record_with_authorization',
      {
        p_token_hash: tokenHash,
        p_user_id: userId,
        p_credential_id: credentialId,
        p_record_id: id,
        p_encrypted_record: encryptedRecord,
      }
    );

    if (error) {
      handleVaultWriteError(error, res, 'record');
      return;
    }

    if (
      !data ||
      typeof data !== 'object' ||
      !('id' in data) ||
      !('encrypted_record' in data) ||
      !('created_at' in data) ||
      !('updated_at' in data)
    ) {
      console.error(
        'Vault record creation RPC returned an invalid response.'
      );

      res.status(503).json({
        success: false,
        message: 'Unable to verify Vault record creation.',
      });

      return;
    }

    const record = data as {
      id: string;
      encrypted_record: z.infer<typeof encryptedVaultRecordSchema>;
      created_at: string;
      updated_at: string;
    };

    res.status(201).json({
      success: true,
      record: {
        id: record.id,
        encryptedRecord: record.encrypted_record,
        createdAt: record.created_at,
        updatedAt: record.updated_at,
      },
    });
  } catch (error) {
    console.error('Vault record creation RPC error:', error);

    res.status(503).json({
      success: false,
      message: 'Unable to save your vault record right now.',
    });
  }
}

/**
 * List encrypted records belonging to the authenticated user.
 *
 * Requires a one-time vault_read authorization grant.
 * Returns at most 100 encrypted records per request.
 * Plaintext credentials and PRF results are never handled here.
 */
export async function getVaultRecords(
  req: Request,
  res: Response
): Promise<void> {
  const userId = getAuthenticatedUserId(req, res);

  if (!userId) return;

  const authorizationToken = authorizationTokenSchema.safeParse(
    req.header('x-vault-authorization')
  );

  const credentialId = credentialIdSchema.safeParse(
    req.header('x-vault-credential-id')
  );

  if (!authorizationToken.success || !credentialId.success) {
    res.status(401).json({
      success: false,
      message: 'Valid Vault passkey authorization is required.',
    });

    return;
  }

  try {
    const tokenHash = hashVaultAuthorizationToken(
      authorizationToken.data
    );

    const { data, error } = await supabase.rpc(
      'read_ofa_vault_records_with_authorization',
      {
        p_token_hash: tokenHash,
        p_user_id: userId,
        p_credential_id: credentialId.data,
      }
    );

    if (error) {
      console.error('Vault record retrieval RPC error:', {
        message: error.message,
        code: error.code,
      });

      res.status(503).json({
        success: false,
        message: 'Unable to retrieve vault records right now.',
      });

      return;
    }

    if (
      !data ||
      typeof data !== 'object' ||
      Array.isArray(data)
    ) {
      res.status(503).json({
        success: false,
        message: 'Invalid response from Vault storage.',
      });

      return;
    }

    const result = data as {
      status?: string;
      records?: Array<{
        id: string;
        encrypted_record: unknown;
        created_at: string;
        updated_at: string;
      }>;
      total?: number;
      has_more?: boolean;
    };

    if (result.status !== 'authorized') {
      res.status(401).json({
        success: false,
        message: 'Vault authorization is invalid or expired. Please authenticate again.',
      });

      return;
    }

    if (
      !Array.isArray(result.records) ||
      typeof result.total !== 'number' ||
      typeof result.has_more !== 'boolean'
    ) {
      res.status(503).json({
        success: false,
        message: 'Invalid Vault records response.',
      });

      return;
    }

    const records = result.records.map((record) => ({
      id: record.id,
      encryptedRecord: record.encrypted_record,
      createdAt: record.created_at,
      updatedAt: record.updated_at,
    }));

    res.setHeader('Cache-Control', 'no-store');

    res.status(200).json({
      success: true,
      records,
      total: result.total,
      hasMore: result.has_more,
    });
  } catch (error) {
    console.error('Vault record retrieval error:', error);

    res.status(503).json({
      success: false,
      message: 'Unable to retrieve vault records right now.',
    });
  }
}