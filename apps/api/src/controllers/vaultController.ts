import type { Request, Response } from 'express';
import { createHash } from 'node:crypto';
import { z } from 'zod';

import { supabase } from '../config/supabase';

/**
 * The Vault API accepts only the cryptographic profile
 * currently implemented by the browser crypto module.
 */

const base64UrlPattern = /^[A-Za-z0-9_-]+$/;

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
  credentialId: z.string()
    .min(1)
    .max(1024)
    .regex(base64UrlPattern),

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
  authorizationToken: z.string()
    .regex(/^[A-Za-z0-9_-]{43}$/),
  credentialId: z.string()
    .min(1)
    .max(1024)
    .regex(base64UrlPattern),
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
  authorizationToken: z.string()
    .regex(/^[A-Za-z0-9_-]{43}$/),
  credentialId: z.string()
    .min(1)
    .max(1024)
    .regex(base64UrlPattern),
}).strict();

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

async function consumeVaultAuthorization(
  req: Request,
  res: Response,
  userId: string,
  scope: 'vault_create' | 'vault_write'
): Promise<boolean> {
  const parsed = z.object({
    authorizationToken: z.string()
      .regex(/^[A-Za-z0-9_-]{43}$/),
    credentialId: z.string()
      .min(1)
      .max(1024)
      .regex(base64UrlPattern),
  }).strict().safeParse(req.body);

  if (!parsed.success) {
    res.status(400).json({
      success: false,
      message: 'Valid Vault passkey authorization is required.',
    });

    return false;
  }

  const { authorizationToken, credentialId } = parsed.data;

  const tokenHash = createHash('sha256')
    .update(authorizationToken)
    .digest('hex');

  try {
    const { data, error } = await supabase.rpc(
      'consume_ofa_vault_authorization',
      {
        p_token_hash: tokenHash,
        p_user_id: userId,
        p_credential_id: credentialId,
        p_scope: scope,
      }
    );

    if (error) {
      console.error('Vault authorization consumption failed:', {
        message: error.message,
        code: error.code,
      });

      res.status(503).json({
        success: false,
        message: 'Unable to verify Vault authorization right now.',
      });

      return false;
    }

    if (data !== true) {
      res.status(403).json({
        success: false,
        message: 'Vault authorization is invalid, expired, or already used.',
      });

      return false;
    }

    return true;
  } catch (error) {
    console.error('Vault authorization error:', error);

    res.status(503).json({
      success: false,
      message: 'Unable to verify Vault authorization right now.',
    });

    return false;
  }
}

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

function getValidatedEnvelope(
  req: Request,
  res: Response,
  userId: string
): z.infer<typeof keyEnvelopeSchema> | null {
  const result = createVaultSchema.safeParse(req.body);

  if (!result.success) {
    res.status(400).json({
      success: false,
      message: 'Invalid vault encryption envelope.',
    });

    return null;
  }

      const keyEnvelope = result.data.keyEnvelope;

  if (!hasValidAccountContext(keyEnvelope, userId)) {
    res.status(400).json({
      success: false,
      message: 'Invalid vault account encryption context.',
    });

    return null;
  }

  return keyEnvelope;
}

/**
 * Create a vault for the authenticated OFA account.
 */
export async function createVault(
  req: Request,
  res: Response
): Promise<void> {
  const userId = getAuthenticatedUserId(req, res);

  if (!userId) return;

  const keyEnvelope = getValidatedEnvelope(
    req,
    res,
    userId
  );

  if (!keyEnvelope) return;

  const authorized = await consumeVaultAuthorization(
    req,
    res,
    userId,
    'vault_create'
  );

  if (!authorized) return;

  try {
    const { data, error } = await supabase
      .from('ofa_vaults')
      .insert({
        user_id: userId,
        key_envelope: keyEnvelope,
      })
      .select('created_at, updated_at')
      .single();

    if (error) {
      if (error.code === '23505') {
        res.status(409).json({
          success: false,
          message: 'A vault already exists for this account.',
        });

        return;
      }

      console.error('Vault creation failed:', {
        message: error.message,
        code: error.code,
      });

      res.status(503).json({
        success: false,
        message: 'Unable to create your vault right now.',
      });

      return;
    }

    res.status(201).json({
      success: true,
      vault: {
        keyEnvelope,
        createdAt: data.created_at,
        updatedAt: data.updated_at,
      },
    });
  } catch (error) {
    console.error('Vault creation error:', error);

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

    const storedEnvelope = keyEnvelopeSchema.safeParse({
      version: data.key_envelope?.version,
      ...data.key_envelope,
    });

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

  const { id, encryptedRecord } = result.data;

  const authorized = await consumeVaultAuthorization(
    req,
    res,
    userId,
    'vault_write'
  );

  if (!authorized) return;

  try {
    const { data, error } = await supabase
      .from('ofa_vault_records')
      .insert({
        id,
        user_id: userId,
        encrypted_record: encryptedRecord,
      })
      .select('id, encrypted_record, created_at, updated_at')
      .single();

    if (error) {
      if (error.code === '23505') {
        res.status(409).json({
          success: false,
          message: 'A vault record with this ID already exists.',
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

      console.error('Vault record creation failed:', {
        message: error.message,
        code: error.code,
      });

      res.status(503).json({
        success: false,
        message: 'Unable to save your vault record right now.',
      });

      return;
    }

    res.status(201).json({
      success: true,
      record: {
        id: data.id,
        encryptedRecord: data.encrypted_record,
        createdAt: data.created_at,
        updatedAt: data.updated_at,
      },
    });
  } catch (error) {
    console.error('Vault record creation error:', error);

    res.status(503).json({
      success: false,
      message: 'Unable to save your vault record right now.',
    });
  }
}

/**
 * List encrypted records belonging to the authenticated user.
 *
 * Returns at most 100 records per request.
 * Plaintext credentials are never handled by this endpoint.
 */
export async function getVaultRecords(
  req: Request,
  res: Response
): Promise<void> {
  const userId = getAuthenticatedUserId(req, res);

  if (!userId) return;

  try {
    const { data, error, count } = await supabase
      .from('ofa_vault_records')
      .select(
        'id, encrypted_record, created_at, updated_at',
        { count: 'exact' }
      )
      .eq('user_id', userId)
      .order('updated_at', { ascending: false })
      .range(0, 99);

    if (error) {
      console.error('Vault record retrieval failed:', {
        message: error.message,
        code: error.code,
      });

      res.status(503).json({
        success: false,
        message: 'Unable to retrieve vault records right now.',
      });

      return;
    }

    const records = (data || []).map((record) => ({
      id: record.id,
      encryptedRecord: record.encrypted_record,
      createdAt: record.created_at,
      updatedAt: record.updated_at,
    }));

    res.status(200).json({
      success: true,
      records,
      total: count ?? records.length,
      hasMore: (count ?? records.length) > records.length,
    });
  } catch (error) {
    console.error('Vault record retrieval error:', error);

    res.status(503).json({
      success: false,
      message: 'Unable to retrieve vault records right now.',
    });
  }
}