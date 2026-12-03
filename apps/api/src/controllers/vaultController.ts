import type { Request, Response } from 'express';
import { z } from 'zod';

import { supabase } from '../config/supabase';

/**
 * The Vault API accepts only the cryptographic profile
 * currently implemented by the browser crypto module.
 */
const base64UrlPattern = /^[A-Za-z0-9_-]+$/;

const keyEnvelopeSchema = z.object({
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

const createVaultSchema = z.object({
  keyEnvelope: keyEnvelopeSchema,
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

function getValidatedEnvelope(
  req: Request,
  res: Response
): z.infer<typeof keyEnvelopeSchema> | null {
  const result = createVaultSchema.safeParse(req.body);

  if (!result.success) {
    res.status(400).json({
      success: false,
      message: 'Invalid vault encryption envelope.',
    });

    return null;
  }

  return result.data.keyEnvelope;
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

  const keyEnvelope = getValidatedEnvelope(req, res);

  if (!keyEnvelope) return;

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

    res.status(200).json({
      success: true,
      vault: {
        keyEnvelope: data.key_envelope,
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
 * Replace the encrypted key envelope for the authenticated account.
 * The client must rewrap the same VEK before calling this endpoint.
 */
export async function updateVault(
  req: Request,
  res: Response
): Promise<void> {
  const userId = getAuthenticatedUserId(req, res);

  if (!userId) return;

  const keyEnvelope = getValidatedEnvelope(req, res);

  if (!keyEnvelope) return;

  try {
    const { data, error } = await supabase
      .from('ofa_vaults')
      .update({
        key_envelope: keyEnvelope,
        updated_at: new Date().toISOString(),
      })
      .eq('user_id', userId)
      .select('created_at, updated_at')
      .maybeSingle();

    if (error) {
      console.error('Vault update failed:', {
        message: error.message,
        code: error.code,
      });

      res.status(503).json({
        success: false,
        message: 'Unable to update your vault right now.',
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

    res.status(200).json({
      success: true,
      vault: {
        keyEnvelope,
        createdAt: data.created_at,
        updatedAt: data.updated_at,
      },
    });
  } catch (error) {
    console.error('Vault update error:', error);

    res.status(503).json({
      success: false,
      message: 'Unable to update your vault right now.',
    });
  }
}