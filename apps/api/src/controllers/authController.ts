import {
  randomUUID,
  randomBytes,
  createHash,
} from 'node:crypto';

import type { Request, Response } from 'express';

import { z } from 'zod';

import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';

import { supabase } from '../config/supabase';
import { webauthnConfig } from '../config/webauthn';
import { sendBrevoEmail } from '../services/emailService';

import type {
  RegistrationResponseJSON,
  AuthenticationResponseJSON,
} from '@simplewebauthn/server';

function getErrorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function logSupabaseError(context: string, error: unknown): void {
  if (typeof error === 'object' && error !== null) {
    const details = error as {
      message?: string;
      code?: string;
      details?: string;
      hint?: string;
    };

    console.error(context, {
      message: details.message,
      code: details.code,
      details: details.details,
      hint: details.hint,
    });

    return;
  }

  console.error(context, error);
}

const SESSION_DURATION_MS = 7 * 24 * 60 * 60 * 1000;

const isProduction = process.env.NODE_ENV === 'production';

const SESSION_COOKIE_NAME = isProduction
  ? '__Host-ofa_session'
  : 'ofa_session';

const sessionCookieOptions = {
  httpOnly: true,
  secure: isProduction,
  sameSite: 'lax',
  path: '/',
  maxAge: SESSION_DURATION_MS,
}as const;

const optionsSchema = z.object({
  displayName: z.string().trim().min(2).max(60),
  email: z
    .string()
    .trim()
    .email('Please provide a valid email address.')
    .max(254)
    .transform((value: string) => value.toLowerCase()),
});

const verifySchema = z.object({
  userId: z.string().uuid(),
  challengeId: z.string().uuid(),
  response: z.record(z.string(), z.unknown()),
});

const loginVerifySchema = z.object({
  challengeId: z.string().uuid(),
  response: z.record(z.string(), z.unknown()),
});

const emailChangePasskeyVerifySchema = z.object({
  challengeId: z.string().uuid(),
  response: z.record(z.string(), z.unknown()),
});

const vaultPrfTestVerifySchema = z.object({
  challengeId: z.string().uuid(),
  response: z.record(z.string(), z.unknown()),
});

const vaultAccessOptionsSchema = z.object({
  scope: z.enum(['vault_create', 'vault_write', 'vault_read']),
  credentialId: z.string().min(1).max(1024).optional(),
});

const vaultAccessVerifySchema = z.object({
  challengeId: z.string().uuid(),
  scope: z.enum(['vault_create', 'vault_write', 'vault_read']),
  response: z.record(z.string(), z.unknown()),
});

const emailChangeRequestSchema = z.object({
  newEmail: z
    .string()
    .trim()
    .email('Please provide a valid email address.')
    .max(254)
    .transform((value: string) => value.toLowerCase()),

  authorizationToken: z
    .string()
    .regex(/^[A-Za-z0-9_-]{43}$/),
});

const emailVerificationSchema = z.object({
  token: z.string().min(32).max(256),
});

const emergencyLockSchema = z.object({
  token: z.string().min(40).max(100),
});

const recoveryStartSchema = z.object({
  email: z.string().trim().email().max(254)
    .transform((value: string) => value.toLowerCase()),
});

const recoveryEmailVerifySchema = z.object({
  token: z.string().min(32).max(256),
});

const recoveryCodeVerifySchema = z.object({
  recoveryToken: z.string().min(40).max(100),
  recoveryCode: z
    .string()
    .trim()
    .toUpperCase()
    .regex(
      /^[A-F0-9]{4}(?:-[A-F0-9]{4}){7}$/,
      'Invalid recovery code format.'
    ),
});

const recoveryAuthenticationOptionsSchema = z.object({
  recoveryToken: z.string().min(40).max(100),
});

const recoveryAuthenticationVerifySchema = z.object({
  recoveryToken: z.string().min(40).max(100),
  challengeId: z.string().uuid(),
  response: z.record(z.string(), z.unknown()),
});

const recoveryRegistrationOptionsSchema = z.object({
  recoveryToken: z.string().min(40).max(100),
});

const recoveryRegistrationVerifySchema = z.object({
  recoveryToken: z.string().min(40).max(100),
  challengeId: z.string().uuid(),
  response: z.record(z.string(), z.unknown()),
});

const recoveryCompletionSchema = z.object({
  recoveryToken: z.string().min(40).max(100),
});

const addPasskeyVerifySchema = z.object({
  challengeId: z.string().uuid(),
  response: z.record(z.string(), z.unknown()),
});

const updateProfileSchema = z.object({
  displayName: z.string().trim().min(2).max(60),
});

const accountDeletionPasskeyVerifySchema = z.object({
  challengeId: z.string().uuid(),
  response: z.record(z.string(), z.unknown()),
});

const deleteAccountSchema = z.object({
  authorizationToken: z
    .string()
    .regex(/^[A-Za-z0-9_-]{43}$/),
  confirmation: z.literal('DELETE MY ACCOUNT'),
});

async function verifyAccountDeletionPasskey(
  req: Request,
  res: Response
) {
  res.setHeader('Cache-Control', 'no-store');

  const userId = req.authUserId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  const parsed = accountDeletionPasskeyVerifySchema.safeParse(
    req.body
  );

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid passkey verification request.',
    });
  }

  const { challengeId, response } = parsed.data;

  try {
    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .select(
        'id, challenge, user_id, ceremony, expires_at, consumed_at'
      )
      .eq('id', challengeId)
      .eq('user_id', userId)
      .eq('ceremony', 'account_deletion_authentication')
      .maybeSingle();

    if (
      challengeError ||
      !challengeRecord ||
      challengeRecord.consumed_at ||
      new Date(challengeRecord.expires_at).getTime() <= Date.now()
    ) {
      return res.status(400).json({
        success: false,
        message:
          'Passkey verification challenge is invalid or expired.',
      });
    }

    const credentialId =
      typeof response.id === 'string'
        ? response.id
        : typeof response.rawId === 'string'
          ? response.rawId
          : null;

    if (!credentialId) {
      return res.status(400).json({
        success: false,
        message: 'No passkey credential was provided.',
      });
    }

    const {
      data: storedCredential,
      error: credentialError,
    } = await supabase
      .from('ofa_passkey_credentials')
      .select(
        'credential_id, user_id, public_key, counter, transports'
      )
      .eq('credential_id', credentialId)
      .eq('user_id', userId)
      .maybeSingle();

    if (credentialError || !storedCredential) {
      return res.status(401).json({
        success: false,
        message:
          'This passkey is not registered to your account.',
      });
    }

    const storedCounter = Number(storedCredential.counter);

    if (
      !Number.isSafeInteger(storedCounter) ||
      storedCounter < 0
    ) {
      return res.status(401).json({
        success: false,
        message: 'Invalid stored authenticator counter.',
      });
    }

    // Validate the optional WebAuthn user handle.
    const suppliedUserHandle = response.userHandle;

    if (
      suppliedUserHandle !== undefined &&
      suppliedUserHandle !== null &&
      suppliedUserHandle !== ''
    ) {
      if (
        typeof suppliedUserHandle !== 'string' ||
        !/^[A-Za-z0-9_-]+$/.test(suppliedUserHandle)
      ) {
        return res.status(401).json({
          success: false,
          message: 'Invalid passkey account handle.',
        });
      }

      const decodedUserHandle = Buffer.from(
        suppliedUserHandle,
        'base64url'
      );

      if (
        decodedUserHandle.toString('base64url') !==
        suppliedUserHandle
      ) {
        return res.status(401).json({
          success: false,
          message: 'Invalid passkey account handle.',
        });
      }

      const expectedUserHandle = Buffer.from(
        userId.replace(/-/g, ''),
        'hex'
      );

      if (
        decodedUserHandle.length !== expectedUserHandle.length ||
        !decodedUserHandle.equals(expectedUserHandle)
      ) {
        return res.status(401).json({
          success: false,
          message: 'Passkey account verification failed.',
        });
      }
    }

    // Verify the WebAuthn assertion.
    let verification;

    try {
      verification = await verifyAuthenticationResponse({
        response:
          response as unknown as AuthenticationResponseJSON,

        expectedChallenge: challengeRecord.challenge,
        expectedOrigin: webauthnConfig.expectedOrigin,
        expectedRPID: webauthnConfig.rpID,

        credential: {
          id: storedCredential.credential_id,

          publicKey: Buffer.from(
            storedCredential.public_key,
            'base64url'
          ),

          counter: storedCounter,
          transports: storedCredential.transports || [],
        },

        requireUserVerification: true,
      });
    } catch (verificationError) {
      console.warn(
        'Account-deletion passkey verification rejected:',
        getErrorMessage(verificationError)
      );

      return res.status(401).json({
        success: false,
        message:
          'Passkey verification failed. Please try again.',
      });
    }

    if (
      !verification.verified ||
      !verification.authenticationInfo ||
      !verification.authenticationInfo.userVerified
    ) {
      return res.status(401).json({
        success: false,
        message: 'Passkey authentication was unsuccessful.',
      });
    }

    const newCounter =
      verification.authenticationInfo.newCounter;

    if (
      !Number.isSafeInteger(newCounter) ||
      newCounter < 0
    ) {
      return res.status(401).json({
        success: false,
        message: 'Invalid authenticator counter.',
      });
    }

    // Generate a short-lived authorization token.
    const authorizationToken = randomBytes(32).toString(
      'base64url'
    );

    // Store only the SHA-256 hash.
    const authorizationTokenHash = createHash('sha256')
      .update(authorizationToken)
      .digest('hex');

    const authorizationExpiresAt = new Date(
      Date.now() + 5 * 60 * 1000
    ).toISOString();

    // Atomically consume challenge, update counter,
    // and issue account-deletion authorization.
    const {
      data: authorizationResult,
      error: authorizationError,
    } = await supabase.rpc(
      'complete_ofa_account_deletion_authentication',
      {
        p_challenge_id: challengeId,
        p_user_id: userId,
        p_credential_id: storedCredential.credential_id,
        p_new_counter: newCounter,
        p_authorization_token_hash: authorizationTokenHash,
        p_authorization_expires_at: authorizationExpiresAt,
      }
    );

    if (authorizationError) {
      logSupabaseError(
        'Account-deletion authorization RPC failed:',
        authorizationError
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to complete passkey verification.',
      });
    }

    const result = authorizationResult as {
      status?: string;
    } | null;

    if (result?.status !== 'authorized') {
      return res.status(401).json({
        success: false,
        message:
          'Passkey verification authorization failed.',
        code: result?.status || 'AUTHORIZATION_FAILED',
      });
    }

    // Return the raw token once. Do not store it in browser storage.
    return res.status(200).json({
      success: true,
      message: 'Passkey reauthentication successful.',
      authorizationToken,
      expiresAt: authorizationExpiresAt,
    });
  } catch (error) {
    console.error(
      'Account-deletion passkey verification error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message:
        'An unexpected passkey verification error occurred.',
    });
  }
}

async function deleteAccount(req: Request, res: Response) {
  res.setHeader('Cache-Control', 'no-store');

  const userId = req.authUserId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  const parsed = deleteAccountSchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message:
        'Provide a valid passkey authorization and type DELETE MY ACCOUNT exactly.',
    });
  }

  try {
    const authorizationTokenHash = createHash('sha256')
      .update(parsed.data.authorizationToken)
      .digest('hex');

    const {
      data: rpcData,
      error: rpcError,
    } = await supabase.rpc('delete_ofa_account', {
      p_user_id: userId,
      p_authorization_token_hash: authorizationTokenHash,
    });

    if (rpcError) {
      logSupabaseError(
        'Account deletion RPC failed:',
        rpcError
      );

      return res.status(500).json({
        success: false,
        message:
          'Unable to delete your account. Please try again.',
      });
    }

    const result = rpcData as {
      status?: string;
      email?: string;
      displayName?: string;
    } | null;

    switch (result?.status) {
      case 'invalid_request':
        return res.status(400).json({
          success: false,
          message: 'The account-deletion request is invalid.',
        });

      case 'invalid_authorization':
        return res.status(401).json({
          success: false,
          message:
            'Your passkey authorization is invalid or expired. Please verify your passkey again.',
        });

      case 'account_unavailable':
        return res.status(403).json({
          success: false,
          message:
            'This account cannot be deleted at this time.',
        });

      case 'deleted':
        break;

      default:
        console.error(
          'Unexpected account-deletion RPC status:',
          result?.status
        );

        return res.status(500).json({
          success: false,
          message:
            'Unable to process your account-deletion request.',
        });
    }

    // The database has deleted the account and dependent records.
    clearSessionCookie(res);

    // Send a best-effort confirmation email.
    if (
      result &&
      typeof result.email === 'string' &&
      result.email.length > 0 &&
      typeof result.displayName === 'string'
    ) {
      const displayName = result.displayName;

      const safeDisplayName = displayName.replace(
        /[&<>"']/g,
        (character) => {
          const entities: Record<string, string> = {
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#39;',
          };

          return entities[character] || character;
        }
      );

      try {
        await sendBrevoEmail({
          toEmail: result.email,
          toName: displayName,
          subject:
            'Your Unwind OFA account has been deleted',

          htmlContent: `
            <div style="font-family: Arial, sans-serif; line-height: 1.6;">
              <h2>Account deletion confirmed</h2>
              <p>Hello ${safeDisplayName},</p>
              <p>Your Unwind OFA account has been permanently deleted.</p>
              <p>Associated account data and active sessions have been removed.</p>
              <p>If you did not request this action, contact Unwind OFA support.</p>
              <p>— Unwind OFA Security</p>
            </div>
          `,

          textContent: `
Hello ${displayName},

Your Unwind OFA account has been permanently deleted.
Associated account data and active sessions have been removed.

If you did not request this action, contact Unwind OFA support.

Unwind OFA Security
          `.trim(),
        });
      } catch (emailError) {
        console.error(
          'Account-deletion confirmation email failed:',
          getErrorMessage(emailError)
        );
      }
    }

    return res.status(200).json({
      success: true,
      message:
        'Your Unwind OFA account has been permanently deleted.',
    });
  } catch (error) {
    console.error(
      'Account deletion error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message:
        'An unexpected error occurred while deleting your account.',
    });
  }
}

async function deletePendingUser(userId: string): Promise<void> {
  try {
    const { error } = await supabase
      .from('ofa_users')
      .delete()
      .eq('id', userId)
      .is('registration_completed_at', null);

    if (error) {
      console.error(
        'Pending user cleanup failed:',
        error.message
      );
    }
  } catch (error) {
    console.error(
      'Pending user cleanup failed:',
      getErrorMessage(error)
    );
  }
}

// --------------------------------------------------
// REGISTRATION
// --------------------------------------------------

async function registerOptions(req: Request, res: Response) {
  const parsed = optionsSchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Please provide a valid display name.',
    });
  }

  const userId = randomUUID();
const displayName = parsed.data.displayName;
const email = parsed.data.email;

  try {
    const { error: userError } = await supabase
  .from('ofa_users')
  .insert({
    id: userId,
    display_name: displayName,
    email,
  });

   if (userError) {
  if (userError.code === '23505') {
    return res.status(409).json({
      success: false,
      message: 'An account with this email address already exists.',
    });
  }

  console.error(
    'OFA user creation failed:',
    userError.message
  );

  return res.status(500).json({
    success: false,
    message: 'Unable to start registration.',
  });
}

    const options = await generateRegistrationOptions({
      rpName: webauthnConfig.rpName,
      rpID: webauthnConfig.rpID,

      userID: Buffer.from(
        userId.replace(/-/g, ''),
        'hex'
      ),

      userName: email,
      userDisplayName: displayName,

      attestationType: 'none',

     authenticatorSelection: {
        authenticatorAttachment: 'platform',
        residentKey: 'required',
        userVerification: 'required',
    },

    extensions: {
      prf: {},
    },

      timeout: 60000,
    });

    const expiresAt = new Date(
      Date.now() + 5 * 60 * 1000
    ).toISOString();

    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .insert({
        challenge: options.challenge,
        user_id: userId,
        ceremony: 'registration',
        expires_at: expiresAt,
      })
      .select('id')
      .single();

    if (challengeError || !challengeRecord) {
      console.error(
        'Registration challenge creation failed:',
        challengeError?.message
      );

      await deletePendingUser(userId);

      return res.status(500).json({
        success: false,
        message: 'Unable to start passkey registration.',
      });
    }

    return res.status(200).json({
      success: true,
      userId,
      challengeId: challengeRecord.id,
      options,
    });
  } catch (error) {
    console.error(
      'Registration options error:',
      getErrorMessage(error)
    );

    await deletePendingUser(userId);

    return res.status(500).json({
      success: false,
      message: 'Unable to generate registration options.',
    });
  }
}

async function registerVerify(req: Request, res: Response) {
  const parsed = verifySchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid registration verification request.',
    });
  }

  const {
    userId,
    challengeId,
    response,
  } = parsed.data;

  try {
    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .select(
        'id, challenge, ceremony, expires_at, consumed_at, user_id'
      )
      .eq('id', challengeId)
      .eq('user_id', userId)
      .maybeSingle();

    if (challengeError || !challengeRecord) {
      return res.status(400).json({
        success: false,
        message: 'Invalid registration challenge.',
      });
    }

    if (
      challengeRecord.ceremony !== 'registration' ||
      challengeRecord.consumed_at ||
      new Date(challengeRecord.expires_at).getTime() <= Date.now()
    ) {
      return res.status(400).json({
        success: false,
        message: 'Registration challenge has expired or was already used.',
      });
    }

    const {
      data: user,
      error: userError,
    } = await supabase
      .from('ofa_users')
      .select(
  'id, display_name, email, registration_completed_at, disabled_at'
)
      .eq('id', userId)
      .maybeSingle();

    if (
      userError ||
      !user ||
      user.registration_completed_at ||
      user.disabled_at
    ) {
      return res.status(400).json({
        success: false,
        message: 'This registration cannot be completed.',
      });
    }

    let verification;

    try {
      verification = await verifyRegistrationResponse({
response: response as unknown as RegistrationResponseJSON,        expectedChallenge: challengeRecord.challenge,
        expectedOrigin: webauthnConfig.expectedOrigin,
        expectedRPID: webauthnConfig.rpID,
        requireUserVerification: true,
      });
    } catch (verificationError) {
      console.warn(
        'Passkey registration verification rejected:',
        getErrorMessage(verificationError)
      );

      return res.status(400).json({
        success: false,
        message: 'Passkey verification failed. Please try again.',
      });
    }

    if (
      !verification.verified ||
      !verification.registrationInfo
    ) {
      return res.status(400).json({
        success: false,
        message: 'Passkey verification was unsuccessful.',
      });
    }

    const {
      credential,
      credentialDeviceType,
      credentialBackedUp,
      aaguid,
    } = verification.registrationInfo;

    if (
      !credential ||
      typeof credential.id !== 'string' ||
      !credential.id ||
      !credential.publicKey ||
      !Number.isSafeInteger(credential.counter) ||
      credential.counter < 0 ||
      !['singleDevice', 'multiDevice'].includes(
        credentialDeviceType
      ) ||
      typeof credentialBackedUp !== 'boolean'
    ) {
      return res.status(400).json({
        success: false,
        message: 'Invalid passkey credential.',
      });
    }

    const transports = Array.isArray(credential.transports)
      ? credential.transports.filter(
  (transport: string) => typeof transport === 'string'
)
      : [];

    const {
      error: completionError,
    } = await supabase.rpc(
      'complete_ofa_registration',
      {
        p_challenge_id: challengeId,
        p_user_id: userId,
        p_credential_id: credential.id,

        p_public_key: Buffer.from(
          credential.publicKey
        ).toString('base64url'),

        p_counter: credential.counter,
        p_transports: transports,
        p_device_type: credentialDeviceType,
        p_backed_up: credentialBackedUp,
        p_aaguid: aaguid || null,
      }
    );

    if (completionError) {
      console.error(
        'Registration completion failed:',
        completionError.message
      );

      return res.status(409).json({
        success: false,
        message: 'Unable to complete registration. Please try again.',
      });
    }

    // Generate a secure email verification token.
const verificationToken = randomBytes(32).toString('hex');

const verificationTokenHash = createHash('sha256')
  .update(verificationToken)
  .digest('hex');

const verificationExpiresAt = new Date(
  Date.now() + 30 * 60 * 1000
).toISOString();

// Store only the token hash.
const { error: emailUpdateError } = await supabase
  .from('ofa_users')
  .update({
    email_verification_token_hash: verificationTokenHash,
    email_verification_expires_at: verificationExpiresAt,
  })
  .eq('id', userId);

if (emailUpdateError) {
  console.error(
    'Email verification token storage failed:',
    emailUpdateError.message
  );

  return res.status(200).json({
    success: true,
    message: 'Passkey registered, but email verification could not be prepared. Please contact support.',
    user: {
      id: userId,
      displayName: user.display_name,
    },
  });
}

// Send the verification email.
try {
  const frontendUrl = process.env.FRONTEND_URL;

  if (!frontendUrl) {
    throw new Error('FRONTEND_URL is not configured.');
  }

  const verificationUrl =
    `${frontendUrl.replace(/\/$/, '')}/verify-email?token=${verificationToken}`;

  await sendBrevoEmail({
    toEmail: user.email,
    toName: user.display_name,
    subject: 'Verify your Unwind OFA email address',

 htmlContent: `
  <div style="font-family: Arial, sans-serif; max-width: 560px; margin: auto; color: #172321;">
    <h2>Verify your Unwind OFA email address</h2>

    <p>Hello ${user.display_name},</p>

    <p>Your passkey has been registered successfully.</p>

    <p>Click the button below to verify your email address:</p>

    <a href="${verificationUrl}"
       style="display:inline-block;padding:12px 20px;background:#087f70;color:white;text-decoration:none;border-radius:6px;font-weight:bold;">
      Verify email address
    </a>

    <p>This link expires in 30 minutes and can only be used once.</p>

    <p>— Unwind OFA Security Team</p>
  </div>
`,

textContent: `
Verify your Unwind OFA email address

Hello ${user.display_name},

Your passkey has been registered successfully.

Verify your email address using this link:

${verificationUrl}

This link expires in 30 minutes and can only be used once.

— Unwind OFA Security Team
`,
  });
} catch (emailError) {
  // Do not undo successful passkey registration.
  console.error(
    'Registration verification email failed:',
    getErrorMessage(emailError)
  );
}

    return res.status(200).json({
      success: true,
      message: 'Your Unwind OFA passkey was registered successfully.',
      user: {
        id: userId,
        displayName: user.display_name,
      },
    });
  } catch (error) {
    console.error(
      'Registration verification error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected registration error occurred.',
    });
  }
}

async function verifyEmail(req: Request, res: Response) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Referrer-Policy', 'no-referrer');
  const parsed = emailVerificationSchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid email verification request.',
    });
  }

  try {
    const tokenHash = createHash('sha256')
      .update(parsed.data.token)
      .digest('hex');

    const now = new Date().toISOString();

    const {
      data: updatedUser,
      error: updateError,
    } = await supabase
      .from('ofa_users')
      .update({
        email_verified_at: now,
        email_verification_token_hash: null,
        email_verification_expires_at: null,
      })
      .eq('email_verification_token_hash', tokenHash)
      .gt('email_verification_expires_at', now)
      .is('email_verified_at', null)
      .select('id, display_name, email')
      .maybeSingle();

    if (updateError) {
      console.error(
        'Email verification update failed:',
        updateError.message
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to verify your email address.',
      });
    }

    if (!updatedUser) {
      return res.status(400).json({
        success: false,
        message: 'This verification link is invalid, expired, or already used.',
      });
    }

    // Send account-created confirmation.
    // Verification remains successful even if email delivery fails.
    try {
      await sendBrevoEmail({
        toEmail: updatedUser.email,
        toName: updatedUser.display_name,
        subject: 'Your Unwind OFA account is ready',

        htmlContent: `
          <div style="font-family: Arial, sans-serif; max-width: 560px; margin: auto; color: #172321;">
            <h2>Welcome to Unwind OFA!</h2>

            <p>Hello ${updatedUser.display_name},</p>

            <p>Your email address has been successfully verified.</p>

            <p>Your passkey registration is complete, and your Unwind OFA account is ready to use.</p>

            <p>You can now sign in securely using your registered passkey.</p>

            <p><strong>Security reminder:</strong> Never share your passkey or account recovery codes with anyone.</p>

            <p>— Unwind OFA Security Team</p>
          </div>
        `,

        textContent: `
Welcome to Unwind OFA!

Hello ${updatedUser.display_name},

Your email address has been successfully verified.

Your passkey registration is complete, and your Unwind OFA account is ready to use.

You can now sign in securely using your registered passkey.

Security reminder: Never share your passkey or account recovery codes with anyone.

— Unwind OFA Security Team
        `,
      });
    } catch (emailError) {
      console.error(
        'Account confirmation email failed:',
        getErrorMessage(emailError)
      );
    }

    return res.status(200).json({
      success: true,
      message: 'Your email address has been verified successfully.',
    });
  } catch (error) {
    console.error(
      'Email verification error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected email verification error occurred.',
    });
  }
}



// --------------------------------------------------
// PASSKEY SIGN-IN
// --------------------------------------------------

async function loginOptions(_req: Request, res: Response) {
  try {
    // Generate discoverable passkey authentication options.
    const options = await generateAuthenticationOptions({
      rpID: webauthnConfig.rpID,
      userVerification: 'required',
      timeout: 60000,
    });

    const expiresAt = new Date(
      Date.now() + 5 * 60 * 1000
    ).toISOString();

    // Store a user-independent authentication challenge.
    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .insert({
        challenge: options.challenge,
        user_id: null,
        ceremony: 'authentication',
        expires_at: expiresAt,
      })
      .select('id')
      .single();

    if (challengeError || !challengeRecord) {
      console.error(
        'Authentication challenge creation failed:',
        challengeError?.message
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to start passkey sign-in.',
      });
    }

    return res.status(200).json({
      success: true,
      challengeId: challengeRecord.id,
      options,
    });
  } catch (error) {
    console.error(
      'Authentication options error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'Unable to generate sign-in options.',
    });
  }
}

async function loginVerify(req: Request, res: Response) {
  const parsed = loginVerifySchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid passkey sign-in request.',
    });
  }

  const {
    challengeId,
    response,
  } = parsed.data;

  try {
    // Retrieve the authentication challenge.
    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .select(
        'id, challenge, ceremony, expires_at, consumed_at'
      )
      .eq('id', challengeId)
      .maybeSingle();

    if (challengeError || !challengeRecord) {
      return res.status(400).json({
        success: false,
        message: 'Invalid authentication challenge.',
      });
    }

    if (
      challengeRecord.ceremony !== 'authentication' ||
      challengeRecord.consumed_at ||
      new Date(challengeRecord.expires_at).getTime() <= Date.now()
    ) {
      return res.status(400).json({
        success: false,
        message: 'Authentication challenge has expired or was already used.',
      });
    }

    // Identify the credential returned by the browser.
    const credentialId =
      typeof response.id === 'string'
        ? response.id
        : typeof response.rawId === 'string'
          ? response.rawId
          : null;

    if (!credentialId) {
      return res.status(400).json({
        success: false,
        message: 'No passkey credential was provided.',
      });
    }

    const {
      data: storedCredential,
      error: credentialError,
    } = await supabase
      .from('ofa_passkey_credentials')
      .select(
        'credential_id, user_id, public_key, counter, transports'
      )
      .eq('credential_id', credentialId)
      .maybeSingle();

    if (credentialError || !storedCredential) {
      return res.status(401).json({
        success: false,
        message: 'This passkey is not recognized.',
      });
    }

    // Load the identity linked to the credential.
    const {
      data: user,
      error: userError,
    } = await supabase
      .from('ofa_users')
 .select(
  'id, display_name, email, registration_completed_at, disabled_at, email_verified_at, emergency_locked_at'
)
      .eq('id', storedCredential.user_id)
      .maybeSingle();

    if (
  userError ||
  !user ||
  !user.registration_completed_at ||
  user.disabled_at ||
  user.emergency_locked_at
) {
  return res.status(401).json({
    success: false,
    message: 'This Unwind OFA account is unavailable.',
  });
}

    if (!user.email_verified_at) {
  return res.status(403).json({
    success: false,
    message: 'Please verify your email address before signing in.',
    code: 'EMAIL_NOT_VERIFIED',
  });
}
    
    // Verify the discoverable credential's user handle
    // when the authenticator provides one.
    //
    // Some authenticators omit userHandle even when the
    // credential ID is available. The credential ID has
    // already been matched to a stored account above.
    const suppliedUserHandle = response.userHandle;

    if (
      suppliedUserHandle !== undefined &&
      suppliedUserHandle !== null &&
      suppliedUserHandle !== ''
    ) {
      if (
        typeof suppliedUserHandle !== 'string' ||
        !/^[A-Za-z0-9_-]+$/.test(suppliedUserHandle)
      ) {
        return res.status(401).json({
          success: false,
          message: 'Invalid passkey account handle.',
        });
      }

      const decodedUserHandle = Buffer.from(
        suppliedUserHandle,
        'base64url'
      );

      // Require canonical base64url encoding.
      if (
        decodedUserHandle.toString('base64url') !==
        suppliedUserHandle
      ) {
        return res.status(401).json({
          success: false,
          message: 'Invalid passkey account handle.',
        });
      }

      const expectedUserHandle = Buffer.from(
        user.id.replace(/-/g, ''),
        'hex'
      );

      if (
        decodedUserHandle.length !== expectedUserHandle.length ||
        !decodedUserHandle.equals(expectedUserHandle)
      ) {
        return res.status(401).json({
          success: false,
          message: 'Passkey account verification failed.',
        });
      }
    }

    // Verify the cryptographic authentication response.
    let verification;

    try {
      verification = await verifyAuthenticationResponse({
response: response as unknown as AuthenticationResponseJSON,        expectedChallenge: challengeRecord.challenge,
        expectedOrigin: webauthnConfig.expectedOrigin,
        expectedRPID: webauthnConfig.rpID,

        credential: {
          id: storedCredential.credential_id,
          publicKey: Buffer.from(
            storedCredential.public_key,
            'base64url'
          ),
          counter: Number(storedCredential.counter),
          transports: storedCredential.transports || [],
        },

        requireUserVerification: true,
      });
    } catch (verificationError) {
      console.warn(
        'Passkey authentication rejected:',
        getErrorMessage(verificationError)
      );

      return res.status(401).json({
        success: false,
        message: 'Passkey verification failed. Please try again.',
      });
    }

    if (
      !verification.verified ||
      !verification.authenticationInfo ||
      !verification.authenticationInfo.userVerified
    ) {
      return res.status(401).json({
        success: false,
        message: 'Passkey authentication was unsuccessful.',
      });
    }

    const newCounter =
      verification.authenticationInfo.newCounter;

    if (
      !Number.isSafeInteger(newCounter) ||
      newCounter < 0
    ) {
      return res.status(401).json({
        success: false,
        message: 'Invalid authenticator counter.',
      });
    }

    // Generate a high-entropy opaque session token.
    const sessionToken = randomBytes(32).toString('base64url');

    // Only its SHA-256 hash is stored in the database.
    const sessionTokenHash = createHash('sha256')
      .update(sessionToken)
      .digest('hex');

    const sessionExpiresAt = new Date(
      Date.now() + SESSION_DURATION_MS
    ).toISOString();

    // Atomically consume the challenge, update the counter,
    // and create the session.
    const {
      data: sessionRecords,
      error: sessionError,
    } = await supabase.rpc(
      'complete_ofa_login',
      {
        p_challenge_id: challengeId,
        p_credential_id: storedCredential.credential_id,
        p_new_counter: newCounter,
        p_session_token_hash: sessionTokenHash,
        p_expires_at: sessionExpiresAt,
      }
    );

    if (sessionError || !sessionRecords?.length) {
      console.error(
        'Passkey session creation failed:',
        sessionError?.message
      );

      return res.status(401).json({
        success: false,
        message: 'Unable to establish your sign-in session.',
      });
    }

    const authenticatedUser = sessionRecords[0];

    // The raw token is sent only as an HTTP-only cookie.
    res.cookie(
      SESSION_COOKIE_NAME,
      sessionToken,
      sessionCookieOptions
    );

    // Generate a one-time emergency lockdown token.
let emergencyLockUrl = null;

try {
  const emergencyToken = randomBytes(32).toString('base64url');

  const emergencyTokenHash = createHash('sha256')
    .update(emergencyToken)
    .digest('hex');

  const emergencyTokenExpiresAt = new Date(
    Date.now() + 15 * 60 * 1000
  ).toISOString();

  const { error: emergencyTokenError } = await supabase
    .from('ofa_emergency_tokens')
    .insert({
      user_id: user.id,
      token_hash: emergencyTokenHash,
      expires_at: emergencyTokenExpiresAt,
    });

  if (emergencyTokenError) {
    throw emergencyTokenError;
  }

  const frontendUrl = new URL(
    '/emergency-lock',
    process.env.FRONTEND_URL
  );

  frontendUrl.searchParams.set('token', emergencyToken);

  emergencyLockUrl = frontendUrl.toString();
} catch (tokenError) {
  console.error(
    'Emergency token generation failed:',
    getErrorMessage(tokenError)
  );
}

    // Send a security notification after successful sign-in.
    // Email delivery failure must never invalidate authentication.
    try {
      const loginTime = new Date().toUTCString();

      await sendBrevoEmail({
        toEmail: user.email,
        toName: user.display_name,
        subject: 'New sign-in to your Unwind OFA account',

        htmlContent: `
  <div style="font-family: Arial, sans-serif; max-width: 560px; margin: auto; color: #172321;">
    <h2>New sign-in to Unwind OFA</h2>

    <p>A successful passkey sign-in was completed for your account.</p>

    <div style="padding: 16px; background: #f0f7f5; border-radius: 8px;">
      <p><strong>Sign-in method:</strong> Passkey</p>
      <p><strong>Date and time:</strong> ${loginTime} (UTC)</p>
    </div>

    <div style="margin-top: 24px; padding: 20px; background: #fff3f0; border-radius: 8px;">
      <h3 style="color: #9b2c20;">Wasn't you?</h3>

      <p>If you did not initiate this sign-in, immediately lock your account and revoke all active sessions.</p>

      ${
        emergencyLockUrl
          ? `<a href="${emergencyLockUrl}"
              style="display:inline-block;padding:12px 20px;background:#b42318;color:white;text-decoration:none;border-radius:6px;font-weight:bold;">
              Secure my account
            </a>`
          : '<p>Emergency protection is temporarily unavailable. Please contact Unwind OFA support.</p>'
      }

      <p style="font-size:13px;color:#666;">
        This link expires in 15 minutes and can only be used once.
      </p>
    </div>

    <p>If you recognize this sign-in, no action is necessary.</p>
    <p>— Unwind OFA Security Team</p>
  </div>
`,

textContent: `
New sign-in to Unwind OFA

A successful passkey sign-in was completed for your account.

Sign-in method: Passkey
Date and time: ${loginTime} (UTC)

If you did not initiate this sign-in, secure your account here:

${emergencyLockUrl || 'Emergency protection is temporarily unavailable.'}

This link expires in 15 minutes and can only be used once.

If you recognize this sign-in, no action is necessary.

— Unwind OFA Security Team
`,
      });
    } catch (emailError) {
      console.error(
        'Login security notification failed:',
        getErrorMessage(emailError)
      );
    }

    return res.status(200).json({
      success: true,
      message: 'You have successfully signed in to Unwind OFA.',
      user: {
        id: authenticatedUser.user_id,
        displayName: authenticatedUser.display_name,
      },
    });
  } catch (error) {
    console.error(
      'Passkey authentication error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected sign-in error occurred.',
    });
  }
}

function getSessionToken(req: Request): string | null {
  const cookies = (req.headers.cookie || '').split(';');

  const sessionCookie = cookies.find((cookie: string) =>
    cookie.trim().startsWith(`${SESSION_COOKIE_NAME}=`)
  );

  if (!sessionCookie) {
    return null;
  }

  const value = sessionCookie.trim().slice(
    SESSION_COOKIE_NAME.length + 1
  );

  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

function clearSessionCookie(res: Response): void {
  res.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    secure: isProduction,
    sameSite: 'lax',
    path: '/',
  });
}

// --------------------------------------------------
// SESSION VALIDATION
// --------------------------------------------------

async function getSession(req: Request, res: Response) {
  const sessionToken = getSessionToken(req);

  if (!sessionToken) {
    return res.status(200).json({
      success: true,
      authenticated: false,
      user: null,
    });
  }

  try {
    const sessionTokenHash = createHash('sha256')
      .update(sessionToken)
      .digest('hex');

    const {
      data: session,
      error: sessionError,
    } = await supabase
      .from('ofa_sessions')
      .select('id, user_id, expires_at, revoked_at')
      .eq('token_hash', sessionTokenHash)
      .maybeSingle();

    if (sessionError) {
      console.error(
        'Session lookup failed:',
        sessionError.message
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to validate your session.',
      });
    }

    if (
      !session ||
      session.revoked_at ||
      new Date(session.expires_at).getTime() <= Date.now()
    ) {
      clearSessionCookie(res);

      return res.status(200).json({
        success: true,
        authenticated: false,
        user: null,
      });
    }

    const {
      data: user,
      error: userError,
    } = await supabase
      .from('ofa_users')
      .select(
  'id, display_name, registration_completed_at, disabled_at, email_verified_at, emergency_locked_at'
)
      .eq('id', session.user_id)
      .maybeSingle();

    if (userError) {
      console.error(
        'Session user lookup failed:',
        userError.message
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to validate your account.',
      });
    }

    if (
  !user ||
  !user.registration_completed_at ||
  user.disabled_at ||
  user.emergency_locked_at ||
  !user.email_verified_at
) {
      // Revoke sessions belonging to invalid or unverified accounts.
      await supabase
        .from('ofa_sessions')
        .update({
          revoked_at: new Date().toISOString(),
        })
        .eq('id', session.id)
        .is('revoked_at', null);

      clearSessionCookie(res);

      return res.status(200).json({
        success: true,
        authenticated: false,
        user: null,
      });
    }

    await supabase
      .from('ofa_sessions')
      .update({
        last_used_at: new Date().toISOString(),
      })
      .eq('id', session.id)
      .is('revoked_at', null);

    return res.status(200).json({
      success: true,
      authenticated: true,
      user: {
        id: user.id,
        displayName: user.display_name,
      },
    });
  } catch (error) {
    console.error(
      'Session validation error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected session error occurred.',
    });
  }
}

// --------------------------------------------------
// LOGOUT
// --------------------------------------------------

async function logout(req: Request, res: Response) {
  const sessionToken = getSessionToken(req);

  if (!sessionToken) {
    clearSessionCookie(res);

    return res.status(200).json({
      success: true,
      message: 'You are signed out.',
    });
  }

  try {
    const sessionTokenHash = createHash('sha256')
      .update(sessionToken)
      .digest('hex');

    const { error: revokeError } = await supabase
      .from('ofa_sessions')
      .update({
        revoked_at: new Date().toISOString(),
      })
      .eq('token_hash', sessionTokenHash)
      .is('revoked_at', null);

    if (revokeError) {
      console.error(
        'Session revocation failed:',
        revokeError.message
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to sign out. Please try again.',
      });
    }

    clearSessionCookie(res);

    return res.status(200).json({
      success: true,
      message: 'You have successfully signed out.',
    });
  } catch (error) {
    console.error(
      'Logout error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected logout error occurred.',
    });
  }
}

async function getProfile(req: Request, res: Response) {
  try {
    const userId = req.authUserId;

    if (!userId) {
      return res.status(401).json({
        success: false,
        message: 'Authentication required.',
      });
    }

    const { data: user, error } = await supabase
      .from('ofa_users')
      .select(
        'display_name, email, email_verified_at, created_at'
      )
      .eq('id', userId)
      .maybeSingle();

    if (error) {
      console.error('Profile lookup failed:', error.message);

      return res.status(500).json({
        success: false,
        message: 'Unable to load account profile.',
      });
    }

    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'Account not found.',
      });
    }

    return res.status(200).json({
  success: true,
  profile: {
    accountId: userId,
    displayName: user.display_name,
    email: user.email,
    emailVerified: Boolean(user.email_verified_at),
    createdAt: user.created_at ?? null,
  },
});
  } catch (error) {
    console.error('Get profile error:', error);

    return res.status(500).json({
      success: false,
      message: 'An unexpected error occurred.',
    });
  }
}

async function updateProfile(req: Request, res: Response) {
  try {
    const userId = req.authUserId;

    if (!userId) {
      return res.status(401).json({
        success: false,
        message: 'Authentication required.',
      });
    }

    const validation = updateProfileSchema.safeParse(req.body);

    if (!validation.success) {
      return res.status(400).json({
        success: false,
        message: 'Display name must be between 2 and 60 characters.',
      });
    }

    const { displayName } = validation.data;

    const { data: user, error } = await supabase
      .from('ofa_users')
      .update({
        display_name: displayName,
        updated_at: new Date().toISOString(),
      })
      .eq('id', userId)
      .select(
        'display_name, email, email_verified_at, created_at'
      )
      .maybeSingle();

    if (error) {
      console.error('Profile update failed:', error.message);

      return res.status(500).json({
        success: false,
        message: 'Unable to update your profile.',
      });
    }

    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'Account not found.',
      });
    }

    return res.status(200).json({
      success: true,
      message: 'Your display name has been updated.',
      profile: {
        displayName: user.display_name,
        email: user.email,
        emailVerified: Boolean(user.email_verified_at),
        createdAt: user.created_at ?? null,
      },
    });
  } catch (error) {
    console.error('Update profile error:', error);

    return res.status(500).json({
      success: false,
      message: 'An unexpected error occurred.',
    });
  }
}

// --------------------------------------------------
// SESSION MANAGEMENT
// --------------------------------------------------

async function getSecurityOverview(req: Request, res: Response) {
  try {
    const userId = req.authUserId;

    if (!userId) {
      return res.status(401).json({
        success: false,
        message: 'Authentication required.',
      });
    }

    const now = new Date().toISOString();

    const [
      { data: user, error: userError },
      { count: passkeyCount, error: passkeyError },
      { count: activeSessionCount, error: sessionError },
    ] = await Promise.all([
      supabase
        .from('ofa_users')
        .select(
          'email_verified_at, disabled_at, emergency_locked_at, registration_completed_at, created_at'
        )
        .eq('id', userId)
        .maybeSingle(),

      supabase
        .from('ofa_passkey_credentials')
        .select('credential_id', {
          count: 'exact',
          head: true,
        })
        .eq('user_id', userId),

      supabase
        .from('ofa_sessions')
        .select('id', {
          count: 'exact',
          head: true,
        })
        .eq('user_id', userId)
        .is('revoked_at', null)
        .gt('expires_at', now),
    ]);

    if (userError || passkeyError || sessionError) {
      console.error('Security overview lookup failed:', {
        userError,
        passkeyError,
        sessionError,
      });

      return res.status(500).json({
        success: false,
        message: 'Unable to load account security information.',
      });
    }

    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'Account not found.',
      });
    }

    return res.status(200).json({
      success: true,
      overview: {
        account: {
          createdAt: user.created_at ?? null,
          registrationComplete: Boolean(
            user.registration_completed_at
          ),
          emailVerified: Boolean(user.email_verified_at),
          disabled: Boolean(user.disabled_at),
          emergencyLocked: Boolean(user.emergency_locked_at),
        },
        protection: {
          passkeyCount: passkeyCount ?? 0,
          activeSessionCount: activeSessionCount ?? 0,
        },
      },
    });
  } catch (error) {
    console.error('Get security overview error:', error);

    return res.status(500).json({
      success: false,
      message: 'An unexpected error occurred.',
    });
  }
}

async function listSessions(req: Request, res: Response) {
  const userId = req.authUserId;
  const sessionToken = getSessionToken(req);

  if (!userId || !sessionToken) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  try {
    const currentTokenHash = createHash('sha256')
      .update(sessionToken)
      .digest('hex');

    const now = new Date().toISOString();

    const { data: sessions, error } = await supabase
      .from('ofa_sessions')
      .select(
        'id, token_hash, created_at, last_used_at, expires_at'
      )
      .eq('user_id', userId)
      .is('revoked_at', null)
      .gt('expires_at', now)
      .order('created_at', { ascending: false });

    if (error) {
      console.error('Session listing failed:', error.message);

      return res.status(500).json({
        success: false,
        message: 'Unable to retrieve your active sessions.',
      });
    }

    return res.status(200).json({
      success: true,
      sessions: (sessions || []).map((session) => ({
        id: session.id,
        createdAt: session.created_at,
        lastUsedAt: session.last_used_at,
        expiresAt: session.expires_at,
        isCurrent: session.token_hash === currentTokenHash,
      })),
    });
  } catch (error) {
    console.error(
      'Session listing error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected error occurred while retrieving sessions.',
    });
  }
}

async function revokeSession(req: Request, res: Response) {
  const userId = req.authUserId;
  const sessionToken = getSessionToken(req);
  const sessionId = z.string().uuid().safeParse(req.params.sessionId);

  if (!userId || !sessionToken) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  if (!sessionId.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid session identifier.',
    });
  }

  try {
    const currentTokenHash = createHash('sha256')
      .update(sessionToken)
      .digest('hex');

    const { data: session, error: lookupError } = await supabase
      .from('ofa_sessions')
      .select('id, token_hash, expires_at')
      .eq('id', sessionId.data)
      .eq('user_id', userId)
      .is('revoked_at', null)
      .maybeSingle();

    if (lookupError) {
      console.error('Session lookup failed:', lookupError.message);

      return res.status(500).json({
        success: false,
        message: 'Unable to locate the requested session.',
      });
    }

    if (
      !session ||
      new Date(session.expires_at).getTime() <= Date.now()
    ) {
      return res.status(404).json({
        success: false,
        message: 'Active session not found.',
      });
    }

    const { error: revokeError } = await supabase
      .from('ofa_sessions')
      .update({
        revoked_at: new Date().toISOString(),
      })
      .eq('id', session.id)
      .eq('user_id', userId)
      .is('revoked_at', null);

    if (revokeError) {
      console.error('Session revocation failed:', revokeError.message);

      return res.status(500).json({
        success: false,
        message: 'Unable to revoke this session.',
      });
    }

    const revokedCurrentSession =
      session.token_hash === currentTokenHash;

    if (revokedCurrentSession) {
      clearSessionCookie(res);
    }

    return res.status(200).json({
      success: true,
      message: 'Session revoked successfully.',
      revokedCurrentSession,
    });
  } catch (error) {
    console.error(
      'Session revocation error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected error occurred while revoking the session.',
    });
  }
}

async function revokeAllSessions(req: Request, res: Response) {
  const userId = req.authUserId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  try {
    const { data: revokedSessions, error } = await supabase
      .from('ofa_sessions')
      .update({
        revoked_at: new Date().toISOString(),
      })
      .eq('user_id', userId)
      .is('revoked_at', null)
      .gt('expires_at', new Date().toISOString())
      .select('id');

    if (error) {
      console.error(
        'All-session revocation failed:',
        error.message
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to sign out of all devices.',
      });
    }

    clearSessionCookie(res);

    return res.status(200).json({
      success: true,
      message: 'You have been signed out of all devices.',
      revokedCount: revokedSessions?.length || 0,
    });
  } catch (error) {
    console.error(
      'All-session revocation error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected error occurred while signing out.',
    });
  }
}

async function emergencyLock(req: Request, res: Response) {
  const parsed = emergencyLockSchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid emergency security request.',
    });
  }

  try {
    const tokenHash = createHash('sha256')
      .update(parsed.data.token)
      .digest('hex');

    const { data, error } = await supabase.rpc(
      'complete_ofa_emergency_lock',
      {
        p_token_hash: tokenHash,
      }
    );

    if (error || !data?.length) {
      console.error(
        'Emergency account lockdown failed:',
        error?.message
      );

      return res.status(400).json({
        success: false,
        message: 'This emergency link is invalid, expired, or already used.',
      });
    }

    // Clear the current browser session if the same browser
    // initiated the emergency action.
    clearSessionCookie(res);

    return res.status(200).json({
      success: true,
      message: 'Your account has been locked and all active sessions have been revoked.',
    });
  } catch (error) {
    console.error(
      'Emergency lockdown error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'Unable to secure your account. Please try again.',
    });
  }
}

// --------------------------------------------------
// ACCOUNT RECOVERY — EMAIL VERIFICATION
// --------------------------------------------------

async function startRecovery(req: Request, res: Response) {
  const parsed = recoveryStartSchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Please provide a valid email address.',
    });
  }

  try {
    const emailToken = randomBytes(32).toString('hex');

    const emailTokenHash = createHash('sha256')
      .update(emailToken)
      .digest('hex');

    const emailTokenExpiresAt = new Date(
      Date.now() + 30 * 60 * 1000
    ).toISOString();

    const { data, error } = await supabase.rpc(
      'start_ofa_recovery',
      {
        p_email: parsed.data.email,
        p_email_token_hash: emailTokenHash,
        p_email_token_expires_at: emailTokenExpiresAt,
      }
    );

    if (error) {
      logSupabaseError('Recovery initiation failed:', error);

      return res.status(500).json({
        success: false,
        message: 'Unable to process your recovery request.',
      });
    }

    // Always return the same public response when no eligible
    // account exists. Never reveal account eligibility.
    if (data?.length) {
      const recoveryUser = data[0];

      try {
        const frontendUrl = process.env.FRONTEND_URL;

        if (!frontendUrl) {
          throw new Error('FRONTEND_URL is not configured.');
        }

        const recoveryUrl = new URL(
          '/recover-account',
          frontendUrl
        );

        recoveryUrl.searchParams.set('token', emailToken);

        await sendBrevoEmail({
          toEmail: recoveryUser.email,
          toName: recoveryUser.display_name,
          subject: 'Unwind OFA account recovery',

          htmlContent: `
            <div style="font-family: Arial, sans-serif; max-width: 560px; margin: auto; color: #172321;">
              <h2>Account recovery requested</h2>

              <p>A recovery request was made for your Unwind OFA account.</p>

              <p>To continue, verify your email address using the button below.</p>

              <a href="${recoveryUrl.toString()}"
                 style="display:inline-block;padding:12px 20px;background:#087f70;color:white;text-decoration:none;border-radius:6px;font-weight:bold;">
                Verify email and continue
              </a>

              <p>This link expires in 30 minutes and can only be used once.</p>

              <p>If you did not request account recovery, you can ignore this email.</p>

              <p>— Unwind OFA Security Team</p>
            </div>
          `,

          textContent: `
Unwind OFA account recovery

A recovery request was made for your account.

Verify your email and continue:

${recoveryUrl.toString()}

This link expires in 30 minutes and can only be used once.

If you did not request account recovery, ignore this email.

— Unwind OFA Security Team
          `,
        });
      } catch (emailError) {
        console.error(
          'Recovery email delivery failed:',
          getErrorMessage(emailError)
        );

        // Do not reveal account existence through email errors.
      }
    }

    return res.status(200).json({
      success: true,
      message: 'If an eligible account exists for that email address, a recovery link will be sent.',
    });
  } catch (error) {
    console.error(
      'Recovery initiation error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'Unable to process your recovery request.',
    });
  }
}

async function verifyRecoveryEmail(req: Request, res: Response) {
  const parsed = recoveryEmailVerifySchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid recovery verification request.',
    });
  }

  try {
    const emailTokenHash = createHash('sha256')
      .update(parsed.data.token)
      .digest('hex');

    const attemptToken = randomBytes(32).toString('base64url');

    const attemptTokenHash = createHash('sha256')
      .update(attemptToken)
      .digest('hex');

    const attemptExpiresAt = new Date(
      Date.now() + 15 * 60 * 1000
    ).toISOString();

    const { data, error } = await supabase.rpc(
      'verify_ofa_recovery_email',
      {
        p_email_token_hash: emailTokenHash,
        p_attempt_token_hash: attemptTokenHash,
        p_attempt_expires_at: attemptExpiresAt,
      }
    );

    if (error) {
      console.error(
        'Recovery email verification failed:',
        getErrorMessage(error)
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to verify your recovery link.',
      });
    }

    if (!data?.length) {
      return res.status(400).json({
        success: false,
        message: 'This recovery link is invalid, expired, or already used.',
      });
    }

    return res.status(200).json({
      success: true,
      message: 'Email verification successful. Continue with your existing passkey.',
      recoveryToken: attemptToken,
    });
  } catch (error) {
    console.error(
      'Recovery email verification error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected recovery verification error occurred.',
    });
  }
}

async function verifyRecoveryCode(req: Request, res: Response) {
  const parsed = recoveryCodeVerifySchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Please provide a valid recovery code.',
    });
  }

  try {
    const attemptTokenHash = createHash('sha256')
      .update(parsed.data.recoveryToken)
      .digest('hex');

    const recoveryCodeHash = createHash('sha256')
      .update(parsed.data.recoveryCode)
      .digest('hex');

    const { data, error } = await supabase.rpc(
      'verify_ofa_recovery_code',
      {
        p_attempt_token_hash: attemptTokenHash,
        p_recovery_code_hash: recoveryCodeHash,
      }
    );

    if (error || !data?.length) {
      if (error) {
        console.error(
          'Recovery code verification failed:',
          getErrorMessage(error)
        );
      }

      return res.status(400).json({
        success: false,
        message: 'The recovery code is invalid, already used, or the recovery session has expired.',
      });
    }

    return res.status(200).json({
      success: true,
      message: 'Recovery code verified successfully.',
    });
  } catch (error) {
    console.error(
      'Recovery code verification error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected recovery code verification error occurred.',
    });
  }
}

async function recoveryAuthenticationOptions(req: Request, res: Response) {
  const parsed = recoveryAuthenticationOptionsSchema.safeParse(
    req.body
  );

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid recovery authentication request.',
    });
  }

  try {
    const attemptTokenHash = createHash('sha256')
      .update(parsed.data.recoveryToken)
      .digest('hex');

    const now = new Date().toISOString();

    const {
      data: attempt,
      error: attemptError,
    } = await supabase
      .from('ofa_recovery_attempts')
      .select('id, user_id')
      .select('id, user_id')
.eq('attempt_token_hash', attemptTokenHash)
.not('email_verified_at', 'is', null)
.is('passkey_verified_at', null)
.is('recovery_code_verified_at', null)
.is('recovery_code_hash', null)
.is('consumed_at', null)
.gt('expires_at', now)
      .maybeSingle();

    if (attemptError || !attempt) {
      return res.status(400).json({
        success: false,
        message: 'Your recovery session is invalid or expired.',
      });
    }

    const {
      data: user,
      error: userError,
    } = await supabase
      .from('ofa_users')
      .select(
  'id, registration_completed_at, disabled_at, email_verified_at'
)
      .eq('id', attempt.user_id)
      .maybeSingle();

    if (
  userError ||
  !user ||
  !user.registration_completed_at ||
  user.disabled_at ||
  !user.email_verified_at
) {
      return res.status(400).json({
        success: false,
        message: 'This account cannot be recovered.',
      });
    }

    const {
      data: credentials,
      error: credentialsError,
    } = await supabase
      .from('ofa_passkey_credentials')
      .select('credential_id, transports')
      .eq('user_id', user.id);

    if (credentialsError) {
      console.error(
        'Recovery credential lookup failed:',
        credentialsError.message
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to retrieve registered passkeys.',
      });
    }

    if (!credentials?.length) {
      return res.status(400).json({
        success: false,
        message: 'No existing passkey is available for recovery.',
      });
    }

    const options = await generateAuthenticationOptions({
      rpID: webauthnConfig.rpID,
      userVerification: 'required',
      timeout: 60000,
      allowCredentials: credentials.map((credential: {
  credential_id: string;
  transports: string[] | null;
}) => ({
        id: credential.credential_id,
        transports: credential.transports || [],
      })),
    });

    const expiresAt = new Date(
      Date.now() + 5 * 60 * 1000
    ).toISOString();

    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .insert({
        challenge: options.challenge,
        user_id: user.id,
        ceremony: 'recovery_authentication',
        expires_at: expiresAt,
      })
      .select('id')
      .single();

    if (challengeError || !challengeRecord) {
      console.error(
        'Recovery authentication challenge creation failed:',
        challengeError?.message
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to start passkey recovery.',
      });
    }

    return res.status(200).json({
      success: true,
      challengeId: challengeRecord.id,
      options,
    });
  } catch (error) {
    console.error(
      'Recovery authentication options error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'Unable to generate recovery authentication options.',
    });
  }
}

async function verifyRecoveryPasskey(req: Request, res: Response) {
  const parsed = recoveryAuthenticationVerifySchema.safeParse(
    req.body
  );

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid recovery passkey verification request.',
    });
  }

  const {
    recoveryToken,
    challengeId,
    response,
  } = parsed.data;

  try {
    const attemptTokenHash = createHash('sha256')
      .update(recoveryToken)
      .digest('hex');

    const now = new Date().toISOString();

    const {
      data: attempt,
      error: attemptError,
    } = await supabase
      .from('ofa_recovery_attempts')
      .select('id, user_id')
      .select('id, user_id')
.eq('attempt_token_hash', attemptTokenHash)
.not('email_verified_at', 'is', null)
.is('passkey_verified_at', null)
.is('recovery_code_verified_at', null)
.is('recovery_code_hash', null)
.is('consumed_at', null)
.gt('expires_at', now)
      .maybeSingle();

    if (attemptError || !attempt) {
      return res.status(400).json({
        success: false,
        message: 'Your recovery session is invalid or expired.',
      });
    }

    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .select(
        'id, challenge, user_id, ceremony, expires_at, consumed_at'
      )
      .eq('id', challengeId)
      .eq('user_id', attempt.user_id)
      .maybeSingle();

    if (
      challengeError ||
      !challengeRecord ||
      challengeRecord.ceremony !== 'recovery_authentication' ||
      challengeRecord.consumed_at ||
      new Date(challengeRecord.expires_at).getTime() <= Date.now()
    ) {
      return res.status(400).json({
        success: false,
        message: 'Recovery authentication challenge is invalid or expired.',
      });
    }

    const {
      data: user,
      error: userError,
    } = await supabase
      .from('ofa_users')
      .select(
  'id, registration_completed_at, disabled_at, email_verified_at'
)
      .eq('id', attempt.user_id)
      .maybeSingle();

    if (
  userError ||
  !user ||
  !user.registration_completed_at ||
  user.disabled_at ||
  !user.email_verified_at
) {
      return res.status(400).json({
        success: false,
        message: 'This account cannot be recovered.',
      });
    }

    const credentialId =
      typeof response.id === 'string'
        ? response.id
        : typeof response.rawId === 'string'
          ? response.rawId
          : null;

    if (!credentialId) {
      return res.status(400).json({
        success: false,
        message: 'No passkey credential was provided.',
      });
    }

    // Only accept a credential belonging to this recovery account.
    const {
      data: storedCredential,
      error: credentialError,
    } = await supabase
      .from('ofa_passkey_credentials')
      .select(
        'credential_id, user_id, public_key, counter, transports'
      )
      .eq('credential_id', credentialId)
      .eq('user_id', user.id)
      .maybeSingle();

    if (credentialError || !storedCredential) {
      return res.status(401).json({
        success: false,
        message: 'This passkey is not registered to the recovery account.',
      });
    }

    let verification;

    const suppliedUserHandle = response.userHandle;

if (
  suppliedUserHandle !== undefined &&
  suppliedUserHandle !== null &&
  suppliedUserHandle !== ''
) {
  if (
    typeof suppliedUserHandle !== 'string' ||
    !/^[A-Za-z0-9_-]+$/.test(suppliedUserHandle)
  ) {
    return res.status(401).json({
      success: false,
      message: 'Invalid passkey account handle.',
    });
  }

  const decodedUserHandle = Buffer.from(
    suppliedUserHandle,
    'base64url'
  );

  const expectedUserHandle = Buffer.from(
    user.id.replace(/-/g, ''),
    'hex'
  );

  if (
    decodedUserHandle.toString('base64url') !== suppliedUserHandle ||
    !decodedUserHandle.equals(expectedUserHandle)
  ) {
    return res.status(401).json({
      success: false,
      message: 'Passkey account verification failed.',
    });
  }
}

    try {
      verification = await verifyAuthenticationResponse({
response: response as unknown as AuthenticationResponseJSON,        expectedChallenge: challengeRecord.challenge,
        expectedOrigin: webauthnConfig.expectedOrigin,
        expectedRPID: webauthnConfig.rpID,

        credential: {
          id: storedCredential.credential_id,
          publicKey: Buffer.from(
            storedCredential.public_key,
            'base64url'
          ),
          counter: Number(storedCredential.counter),
          transports: storedCredential.transports || [],
        },

        requireUserVerification: true,
      });
    } catch (verificationError) {
      console.warn(
        'Recovery passkey verification rejected:',
        getErrorMessage(verificationError)
      );

      return res.status(401).json({
        success: false,
        message: 'Passkey verification failed. Please try again.',
      });
    }

    if (
      !verification.verified ||
      !verification.authenticationInfo ||
      !verification.authenticationInfo.userVerified
    ) {
      return res.status(401).json({
        success: false,
        message: 'Passkey verification was unsuccessful.',
      });
    }

    const newCounter =
      verification.authenticationInfo.newCounter;

    if (
      !Number.isSafeInteger(newCounter) ||
      newCounter < 0
    ) {
      return res.status(401).json({
        success: false,
        message: 'Invalid authenticator counter.',
      });
    }

    // Atomically consume the recovery challenge,
    // update the credential counter, and mark the
    // recovery attempt as passkey-verified.
    const {
      data: recoveryRecords,
      error: recoveryError,
    } = await supabase.rpc(
      'complete_ofa_recovery_authentication',
      {
        p_attempt_token_hash: attemptTokenHash,
        p_challenge_id: challengeId,
        p_credential_id: storedCredential.credential_id,
        p_new_counter: newCounter,
      }
    );

    if (recoveryError || !recoveryRecords?.length) {
      console.error(
        'Recovery passkey completion failed:',
        recoveryError?.message
      );

      return res.status(401).json({
        success: false,
        message: 'Unable to verify the recovery passkey.',
      });
    }

    return res.status(200).json({
      success: true,
      message: 'Existing passkey verified successfully.',
    });
  } catch (error) {
    console.error(
      'Recovery passkey verification error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected recovery authentication error occurred.',
    });
  }
}


async function recoveryRegistrationOptions(req: Request, res: Response) {
  const parsed = recoveryRegistrationOptionsSchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid replacement passkey request.',
    });
  }

  try {
    const attemptTokenHash = createHash('sha256')
      .update(parsed.data.recoveryToken)
      .digest('hex');

    const now = new Date().toISOString();

    const { data: attempt, error: attemptError } = await supabase
  .from('ofa_recovery_attempts')
  .select(`
    id,
    user_id,
    recovery_credential_id,
    passkey_verified_at,
    recovery_code_verified_at,
    recovery_code_hash
  `)
  .eq('attempt_token_hash', attemptTokenHash)
  .not('email_verified_at', 'is', null)
  .is('consumed_at', null)
  .is('recovery_credential_id', null)
  .gt('expires_at', now)
  .maybeSingle();

    const hasPasskeyProof =
  attempt?.passkey_verified_at !== null &&
  attempt?.passkey_verified_at !== undefined;

const hasRecoveryCodeProof =
  attempt?.recovery_code_verified_at !== null &&
  attempt?.recovery_code_verified_at !== undefined &&
  attempt?.recovery_code_hash !== null &&
  attempt?.recovery_code_hash !== undefined;

const hasValidExclusiveProof =
  (
    hasPasskeyProof &&
    !hasRecoveryCodeProof &&
    !attempt?.recovery_code_verified_at &&
    !attempt?.recovery_code_hash
  ) ||
  (
    !hasPasskeyProof &&
    hasRecoveryCodeProof
  );

if (attemptError || !attempt || !hasValidExclusiveProof) {
  return res.status(400).json({
    success: false,
    message: 'Your recovery session is invalid, expired, or already used.',
  });
}

    const { data: user, error: userError } = await supabase
      .from('ofa_users')
   .select(
  'id, display_name, email, registration_completed_at, disabled_at, email_verified_at'
)
      .eq('id', attempt.user_id)
      .maybeSingle();

    if (
  userError ||
  !user ||
  !user.registration_completed_at ||
  user.disabled_at ||
  !user.email_verified_at
) {
      return res.status(400).json({
        success: false,
        message: 'This account cannot be recovered.',
      });
    }

const options = await generateRegistrationOptions({
  rpName: webauthnConfig.rpName,
  rpID: webauthnConfig.rpID,

  userID: Buffer.from(
    user.id.replace(/-/g, ''),
    'hex'
  ),

  userName: user.email,
  userDisplayName: user.display_name,

  attestationType: 'none',

  authenticatorSelection: {
    authenticatorAttachment: 'platform',
    residentKey: 'required',
    userVerification: 'required',
  },

  // Intentionally omit excludeCredentials during recovery.
  // The user must be able to register a replacement passkey
  // even when the authenticator already has an older credential.

  timeout: 60000,
});

    const expiresAt = new Date(
      Date.now() + 5 * 60 * 1000
    ).toISOString();

    const { data: challengeRecord, error: challengeError } =
      await supabase
        .from('ofa_auth_challenges')
        .insert({
          challenge: options.challenge,
          user_id: user.id,
          ceremony: 'recovery_registration',
          expires_at: expiresAt,
        })
        .select('id')
        .single();

    if (challengeError || !challengeRecord) {
      console.error(
        'Replacement registration challenge failed:',
        challengeError?.message
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to start replacement passkey registration.',
      });
    }

    return res.status(200).json({
      success: true,
      challengeId: challengeRecord.id,
      options,
    });
  } catch (error) {
    console.error(
      'Recovery registration options error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'Unable to generate replacement passkey options.',
    });
  }
}

async function verifyRecoveryRegistration(req: Request, res: Response) {
  const parsed = recoveryRegistrationVerifySchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid replacement passkey verification request.',
    });
  }

  const {
    recoveryToken,
    challengeId,
    response,
  } = parsed.data;

  try {
    const attemptTokenHash = createHash('sha256')
      .update(recoveryToken)
      .digest('hex');

    const now = new Date().toISOString();

    const { data: attempt, error: attemptError } = await supabase
  .from('ofa_recovery_attempts')
  .select(`
    id,
    user_id,
    recovery_credential_id,
    passkey_verified_at,
    recovery_code_verified_at,
    recovery_code_hash
  `)
  .eq('attempt_token_hash', attemptTokenHash)
  .not('email_verified_at', 'is', null)
  .is('consumed_at', null)
  .is('recovery_credential_id', null)
  .gt('expires_at', now)
  .maybeSingle();

    const hasPasskeyProof =
  attempt?.passkey_verified_at !== null &&
  attempt?.passkey_verified_at !== undefined;

const hasRecoveryCodeProof =
  attempt?.recovery_code_verified_at !== null &&
  attempt?.recovery_code_verified_at !== undefined &&
  attempt?.recovery_code_hash !== null &&
  attempt?.recovery_code_hash !== undefined;

const hasValidExclusiveProof =
  (
    hasPasskeyProof &&
    !hasRecoveryCodeProof &&
    !attempt?.recovery_code_verified_at &&
    !attempt?.recovery_code_hash
  ) ||
  (
    !hasPasskeyProof &&
    hasRecoveryCodeProof
  );

if (attemptError || !attempt || !hasValidExclusiveProof) {
  return res.status(400).json({
    success: false,
    message: 'Your recovery session is invalid, expired, or already used.',
  });
}

    const { data: challengeRecord, error: challengeError } =
      await supabase
        .from('ofa_auth_challenges')
        .select(
          'id, challenge, user_id, ceremony, expires_at, consumed_at'
        )
        .eq('id', challengeId)
        .eq('user_id', attempt.user_id)
        .maybeSingle();

    if (
      challengeError ||
      !challengeRecord ||
      challengeRecord.ceremony !== 'recovery_registration' ||
      challengeRecord.consumed_at ||
      new Date(challengeRecord.expires_at).getTime() <= Date.now()
    ) {
      return res.status(400).json({
        success: false,
        message: 'Replacement registration challenge is invalid or expired.',
      });
    }

    const { data: user, error: userError } = await supabase
      .from('ofa_users')
      .select(
  'id, registration_completed_at, disabled_at, email_verified_at'
)
      .eq('id', attempt.user_id)
      .maybeSingle();

    if (
  userError ||
  !user ||
  !user.registration_completed_at ||
  user.disabled_at ||
  !user.email_verified_at
) {
      return res.status(400).json({
        success: false,
        message: 'This account cannot be recovered.',
      });
    }

    let verification;

    try {
      verification = await verifyRegistrationResponse({
  response: response as unknown as RegistrationResponseJSON,
  expectedChallenge: challengeRecord.challenge,
  expectedOrigin: webauthnConfig.expectedOrigin,
  expectedRPID: webauthnConfig.rpID,
  requireUserVerification: true,
});
    } catch (verificationError) {
      console.warn(
        'Replacement passkey verification rejected:',
        getErrorMessage(verificationError)
      );

      return res.status(400).json({
        success: false,
        message: 'Replacement passkey verification failed.',
      });
    }

    if (!verification.verified || !verification.registrationInfo) {
      return res.status(400).json({
        success: false,
        message: 'Replacement passkey registration was unsuccessful.',
      });
    }

    const {
      credential,
      credentialDeviceType,
      credentialBackedUp,
      aaguid,
    } = verification.registrationInfo;

    if (
      !credential ||
      typeof credential.id !== 'string' ||
      !credential.id ||
      !credential.publicKey ||
      !Number.isSafeInteger(credential.counter) ||
      credential.counter < 0 ||
      !['singleDevice', 'multiDevice'].includes(
        credentialDeviceType
      ) ||
      typeof credentialBackedUp !== 'boolean'
    ) {
      return res.status(400).json({
        success: false,
        message: 'Invalid replacement passkey credential.',
      });
    }

    const transports = Array.isArray(credential.transports)
      ? credential.transports.filter(
  (transport: string) => typeof transport === 'string'
)
      : [];

    const { data: recoveryRecords, error: recoveryError } =
      await supabase.rpc('register_ofa_recovery_passkey', {
        p_attempt_token_hash: attemptTokenHash,
        p_challenge_id: challengeId,
        p_credential_id: credential.id,
        p_public_key: Buffer.from(
          credential.publicKey
        ).toString('base64url'),
        p_counter: credential.counter,
        p_transports: transports,
        p_device_type: credentialDeviceType,
        p_backed_up: credentialBackedUp,
        p_aaguid: aaguid || null,
      });

    if (recoveryError || !recoveryRecords?.length) {
      console.error(
        'Replacement passkey storage failed:',
        recoveryError?.message
      );

      return res.status(409).json({
        success: false,
        message: 'Unable to register the replacement passkey.',
      });
    }

    return res.status(200).json({
      success: true,
      message: 'Replacement passkey registered successfully.',
    });
  } catch (error) {
    console.error(
      'Replacement passkey registration error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected replacement registration error occurred.',
    });
  }
}

async function completeRecovery(req: Request, res: Response) {
  const parsed = recoveryCompletionSchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid recovery completion request.',
    });
  }

  try {
    const attemptTokenHash = createHash('sha256')
      .update(parsed.data.recoveryToken)
      .digest('hex');

    // Generate ten independent 128-bit recovery codes.
    // Plaintext codes are never stored in the database.
    const recoveryCodes = Array.from(
      { length: 10 },
      () => {
        const rawCode = randomBytes(16)
          .toString('hex')
          .toUpperCase();

        return (rawCode.match(/.{1,4}/g) ?? []).join('-');
      }
    );

    // Hash the exact displayed code before storing it.
    const recoveryCodeHashes = recoveryCodes.map((code) =>
      createHash('sha256')
        .update(code)
        .digest('hex')
    );

    // The database RPC atomically:
    // - validates the recovery attempt and replacement passkey
    // - revokes active sessions
    // - removes old passkeys, retaining the replacement
    // - replaces old recovery codes
    // - consumes the recovery attempt
    // - unlocks the account
    const { data, error } = await supabase.rpc(
      'complete_ofa_recovery',
      {
        p_attempt_token_hash: attemptTokenHash,
        p_recovery_code_hashes: recoveryCodeHashes,
      }
    );

    if (error || !data?.length) {
      console.error(
        'Final account recovery failed:',
        error?.message
      );

      return res.status(409).json({
        success: false,
        message:
          'Unable to complete account recovery. Your account has not been confirmed as unlocked.',
      });
    }

    return res.status(200).json({
      success: true,
      message:
        'Your account has been recovered successfully. Save your new recovery codes securely.',
      recoveryCodes,
      user: {
        id: data[0].recovery_user_id,
        displayName: data[0].display_name,
      },
    });
  } catch (error) {
    console.error(
      'Final account recovery error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected account recovery error occurred.',
    });
  }
}

async function addPasskeyOptions(req: Request, res: Response) {
  const userId = req.authUserId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  try {
    // Confirm the authenticated account is still eligible.
    const { data: user, error: userError } = await supabase
      .from('ofa_users')
      .select(
        'id, display_name, email, registration_completed_at, disabled_at, email_verified_at, emergency_locked_at'
      )
      .eq('id', userId)
      .maybeSingle();

    if (
      userError ||
      !user ||
      !user.registration_completed_at ||
      user.disabled_at ||
      !user.email_verified_at ||
      user.emergency_locked_at
    ) {
      return res.status(403).json({
        success: false,
        message: 'This account cannot register another passkey.',
      });
    }

    // Retrieve this account's existing credentials.
    const {
      data: credentials,
      error: credentialsError,
    } = await supabase
      .from('ofa_passkey_credentials')
      .select('credential_id')
      .eq('user_id', userId);

    if (credentialsError) {
      console.error(
        'Existing passkey lookup failed:',
        credentialsError.message
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to retrieve your existing passkeys.',
      });
    }

    const options = await generateRegistrationOptions({
      rpName: webauthnConfig.rpName,
      rpID: webauthnConfig.rpID,

      userID: Buffer.from(
        user.id.replace(/-/g, ''),
        'hex'
      ),

      userName: user.email,
      userDisplayName: user.display_name,

      attestationType: 'none',

      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        residentKey: 'required',
        userVerification: 'required',
      },

      // Ask the authenticator not to create a duplicate
      // credential that is already registered to this account.
      excludeCredentials: (credentials || []).map(
        (credential) => ({
          id: credential.credential_id,
        })
      ),

      timeout: 60000,
    });

    const expiresAt = new Date(
      Date.now() + 5 * 60 * 1000
    ).toISOString();

    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .insert({
        challenge: options.challenge,
        user_id: userId,
        ceremony: 'passkey_addition',
        expires_at: expiresAt,
      })
      .select('id')
      .single();

    if (challengeError || !challengeRecord) {
      console.error(
        'Add-passkey challenge creation failed:',
        challengeError?.message
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to start passkey registration.',
      });
    }

    return res.status(200).json({
      success: true,
      challengeId: challengeRecord.id,
      options,
    });
  } catch (error) {
    console.error(
      'Add-passkey options error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'Unable to generate passkey registration options.',
    });
  }
}

async function verifyAddPasskey(req: Request, res: Response) {
  const userId = req.authUserId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  const parsed = addPasskeyVerifySchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid passkey verification request.',
    });
  }

  const { challengeId, response } = parsed.data;

  try {
    // Retrieve a challenge belonging to this authenticated user.
    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .select(
        'id, challenge, user_id, ceremony, expires_at, consumed_at'
      )
      .eq('id', challengeId)
      .eq('user_id', userId)
      .maybeSingle();

    if (
      challengeError ||
      !challengeRecord ||
      challengeRecord.ceremony !== 'passkey_addition' ||
      challengeRecord.consumed_at ||
      new Date(challengeRecord.expires_at).getTime() <= Date.now()
    ) {
      return res.status(400).json({
        success: false,
        message: 'Passkey registration challenge is invalid or expired.',
      });
    }

    // Recheck account eligibility before accepting a new credential.
    const {
      data: user,
      error: userError,
    } = await supabase
      .from('ofa_users')
      .select(
        'id, registration_completed_at, disabled_at, email_verified_at, emergency_locked_at'
      )
      .eq('id', userId)
      .maybeSingle();

    if (
      userError ||
      !user ||
      !user.registration_completed_at ||
      user.disabled_at ||
      !user.email_verified_at ||
      user.emergency_locked_at
    ) {
      return res.status(403).json({
        success: false,
        message: 'This account cannot register another passkey.',
      });
    }

    let verification;

    try {
      verification = await verifyRegistrationResponse({
        response: response as unknown as RegistrationResponseJSON,
        expectedChallenge: challengeRecord.challenge,
        expectedOrigin: webauthnConfig.expectedOrigin,
        expectedRPID: webauthnConfig.rpID,
        requireUserVerification: true,
      });
    } catch (verificationError) {
      console.warn(
        'Additional passkey verification rejected:',
        getErrorMessage(verificationError)
      );

      return res.status(400).json({
        success: false,
        message: 'Passkey verification failed. Please try again.',
      });
    }

    if (
      !verification.verified ||
      !verification.registrationInfo
    ) {
      return res.status(400).json({
        success: false,
        message: 'Passkey registration was unsuccessful.',
      });
    }

    const {
      credential,
      credentialDeviceType,
      credentialBackedUp,
      aaguid,
    } = verification.registrationInfo;

    if (
      !credential ||
      typeof credential.id !== 'string' ||
      !credential.id ||
      !credential.publicKey ||
      !Number.isSafeInteger(credential.counter) ||
      credential.counter < 0 ||
      !['singleDevice', 'multiDevice'].includes(
        credentialDeviceType
      ) ||
      typeof credentialBackedUp !== 'boolean'
    ) {
      return res.status(400).json({
        success: false,
        message: 'Invalid passkey credential.',
      });
    }

    const transports = Array.isArray(credential.transports)
      ? credential.transports
      : [];

    // Atomically consume the challenge and store the new credential.
    const { error: completionError } = await supabase.rpc(
      'complete_ofa_add_passkey',
      {
        p_challenge_id: challengeId,
        p_user_id: userId,
        p_credential_id: credential.id,

        p_public_key: Buffer.from(
          credential.publicKey
        ).toString('base64url'),

        p_counter: credential.counter,
        p_transports: transports,
        p_device_type: credentialDeviceType,
        p_backed_up: credentialBackedUp,
        p_aaguid: aaguid || null,
      }
    );

    if (completionError) {
      console.error(
        'Additional passkey storage failed:',
        completionError.message
      );

      return res.status(409).json({
        success: false,
        message:
          'Unable to add this passkey. It may already be registered.',
      });
    }

    return res.status(200).json({
      success: true,
      message: 'Your additional passkey was registered successfully.',
    });
  } catch (error) {
    console.error(
      'Additional passkey verification error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected passkey registration error occurred.',
    });
  }
}

async function listPasskeys(req: Request, res: Response) {
  const userId = req.authUserId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  try {
    const { data: credentials, error } = await supabase
      .from('ofa_passkey_credentials')
      .select(
        'credential_id, label, device_type, backed_up, transports, aaguid, created_at, last_used_at'
      )
      .eq('user_id', userId)
      .order('created_at', { ascending: true });

    if (error) {
      console.error('Passkey listing failed:', error.message);

      return res.status(500).json({
        success: false,
        message: 'Unable to retrieve your registered passkeys.',
      });
    }

    return res.status(200).json({
      success: true,
      passkeys: (credentials || []).map((credential) => ({
        credentialId: credential.credential_id,
        label: credential.label ?? null,
        deviceType: credential.device_type,
        backedUp: credential.backed_up,
        transports: credential.transports || [],
        aaguid: credential.aaguid,
        createdAt: credential.created_at,
        lastUsedAt: credential.last_used_at,
      })),
    });
  } catch (error) {
    console.error('Passkey listing error:', getErrorMessage(error));

    return res.status(500).json({
      success: false,
      message: 'An unexpected error occurred while retrieving passkeys.',
    });
  }
}

async function renamePasskey(req: Request, res: Response) {
  const userId = req.authUserId;
  const { credentialId } = req.params;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  if (
    typeof credentialId !== 'string' ||
    credentialId.length === 0 ||
    credentialId.length > 1024
  ) {
    return res.status(400).json({
      success: false,
      message: 'Invalid passkey credential ID.',
    });
  }

  const label =
    typeof req.body?.label === 'string'
      ? req.body.label.trim()
      : '';

  if (!label || label.length > 50) {
    return res.status(400).json({
      success: false,
      message: 'Passkey name must be between 1 and 50 characters.',
    });
  }

  try {
    const { data, error } = await supabase
      .from('ofa_passkey_credentials')
      .update({ label })
      .eq('credential_id', credentialId)
      .eq('user_id', userId)
      .select('credential_id, label')
      .maybeSingle();

    if (error) {
      console.error('Passkey rename failed:', error.message);

      return res.status(500).json({
        success: false,
        message: 'Unable to rename your passkey.',
      });
    }

    if (!data) {
      return res.status(404).json({
        success: false,
        message: 'Passkey not found.',
      });
    }

    return res.status(200).json({
      success: true,
      message: 'Passkey renamed successfully.',
      passkey: {
        credentialId: data.credential_id,
        label: data.label,
      },
    });
  } catch (error) {
    console.error(
      'Passkey rename error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected error occurred while renaming your passkey.',
    });
  }
}

async function revokePasskey(req: Request, res: Response) {
  const userId = req.authUserId;
  const credentialId = req.params.credentialId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  if (
    typeof credentialId !== 'string' ||
    credentialId.length === 0 ||
    credentialId.length > 1024
  ) {
    return res.status(400).json({
      success: false,
      message: 'Invalid passkey credential ID.',
    });
  }

  try {
    const { data, error } = await supabase.rpc(
      'revoke_ofa_passkey',
      {
        p_user_id: userId,
        p_credential_id: credentialId,
      }
    );

    if (error) {
      console.error('Passkey revocation failed:', error.message);

      return res.status(500).json({
        success: false,
        message: 'Unable to revoke your passkey.',
      });
    }

    const result = data as {
      success?: boolean;
      code?: string;
      remainingPasskeys?: number;
    } | null;

    if (!result?.success) {
      if (result?.code === 'LAST_PASSKEY') {
        return res.status(409).json({
          success: false,
          code: 'LAST_PASSKEY',
          message:
            'Register another passkey before revoking this one.',
        });
      }

      if (result?.code === 'PASSKEY_NOT_FOUND') {
        return res.status(404).json({
          success: false,
          message: 'Passkey not found.',
        });
      }

      if (result?.code === 'USER_NOT_FOUND') {
        return res.status(404).json({
          success: false,
          message: 'Account not found.',
        });
      }

      return res.status(400).json({
        success: false,
        message: 'Unable to revoke this passkey.',
      });
    }

    return res.status(200).json({
      success: true,
      message: 'Passkey revoked successfully.',
      remainingPasskeys: result.remainingPasskeys,
    });
  } catch (error) {
    console.error(
      'Passkey revocation error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected error occurred while revoking your passkey.',
    });
  }
}

async function emailChangePasskeyOptions(
  req: Request,
  res: Response
) {
  const userId = req.authUserId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  try {
    // Confirm the account is eligible for sensitive account changes.
    const { data: user, error: userError } = await supabase
      .from('ofa_users')
      .select(
        'id, registration_completed_at, disabled_at, email_verified_at, emergency_locked_at'
      )
      .eq('id', userId)
      .maybeSingle();

    if (
      userError ||
      !user ||
      !user.registration_completed_at ||
      user.disabled_at ||
      !user.email_verified_at ||
      user.emergency_locked_at
    ) {
      return res.status(403).json({
        success: false,
        message: 'This account cannot perform email changes.',
      });
    }

    // Only this account's registered passkeys may authenticate.
    const {
      data: credentials,
      error: credentialsError,
    } = await supabase
      .from('ofa_passkey_credentials')
      .select('credential_id, transports')
      .eq('user_id', userId);

    if (credentialsError) {
      logSupabaseError(
        'Email-change passkey lookup failed:',
        credentialsError
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to retrieve your registered passkeys.',
      });
    }

    if (!credentials?.length) {
      return res.status(400).json({
        success: false,
        message: 'No registered passkey is available.',
      });
    }

    const options = await generateAuthenticationOptions({
      rpID: webauthnConfig.rpID,
      userVerification: 'required',
      timeout: 60000,
      allowCredentials: credentials.map((credential) => ({
        id: credential.credential_id,
        transports: credential.transports || [],
      })),
    });

    const expiresAt = new Date(
      Date.now() + 5 * 60 * 1000
    ).toISOString();

    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .insert({
        challenge: options.challenge,
        user_id: userId,
        ceremony: 'email_change_authentication',
        expires_at: expiresAt,
      })
      .select('id')
      .single();

    if (challengeError || !challengeRecord) {
      logSupabaseError(
        'Email-change challenge creation failed:',
        challengeError
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to start passkey verification.',
      });
    }

    return res.status(200).json({
      success: true,
      challengeId: challengeRecord.id,
      options,
    });
  } catch (error) {
    console.error(
      'Email-change passkey options error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'Unable to generate passkey verification options.',
    });
  }
}

async function accountDeletionPasskeyOptions(
  req: Request,
  res: Response
) {
  res.setHeader('Cache-Control', 'no-store');

  const userId = req.authUserId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  try {
    // Verify that the account is eligible for deletion.
    const { data: user, error: userError } = await supabase
      .from('ofa_users')
      .select(
        'id, registration_completed_at, disabled_at, email_verified_at, emergency_locked_at'
      )
      .eq('id', userId)
      .maybeSingle();

    if (
      userError ||
      !user ||
      !user.registration_completed_at ||
      user.disabled_at ||
      !user.email_verified_at ||
      user.emergency_locked_at
    ) {
      return res.status(403).json({
        success: false,
        message: 'This account cannot be deleted at this time.',
      });
    }

    // Retrieve only this account's registered passkeys.
    const {
      data: credentials,
      error: credentialsError,
    } = await supabase
      .from('ofa_passkey_credentials')
      .select('credential_id, transports')
      .eq('user_id', userId);

    if (credentialsError) {
      logSupabaseError(
        'Account-deletion passkey lookup failed:',
        credentialsError
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to retrieve your registered passkeys.',
      });
    }

    if (!credentials?.length) {
      return res.status(400).json({
        success: false,
        message:
          'No registered passkey is available for account deletion.',
      });
    }

    // Generate WebAuthn authentication options.
    const options = await generateAuthenticationOptions({
      rpID: webauthnConfig.rpID,
      userVerification: 'required',
      timeout: 60000,
      allowCredentials: credentials.map((credential) => ({
        id: credential.credential_id,
        transports: credential.transports || [],
      })),
    });

    // Create a five-minute challenge.
    const expiresAt = new Date(
      Date.now() + 5 * 60 * 1000
    ).toISOString();

    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .insert({
        challenge: options.challenge,
        user_id: userId,
        ceremony: 'account_deletion_authentication',
        expires_at: expiresAt,
      })
      .select('id')
      .single();

    if (challengeError || !challengeRecord) {
      logSupabaseError(
        'Account-deletion challenge creation failed:',
        challengeError
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to start passkey verification.',
      });
    }

    return res.status(200).json({
      success: true,
      challengeId: challengeRecord.id,
      options,
    });
  } catch (error) {
    console.error(
      'Account-deletion passkey options error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'Unable to generate passkey verification options.',
    });
  }
}

async function verifyEmailChangePasskey(
  req: Request,
  res: Response
) {
  const userId = req.authUserId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  const parsed = emailChangePasskeyVerifySchema.safeParse(
    req.body
  );

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid passkey verification request.',
    });
  }

  const { challengeId, response } = parsed.data;

  try {
    // Retrieve a challenge belonging to this authenticated account.
    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .select(
        'id, challenge, user_id, ceremony, expires_at, consumed_at'
      )
      .eq('id', challengeId)
      .eq('user_id', userId)
      .eq('ceremony', 'email_change_authentication')
      .maybeSingle();

    if (
      challengeError ||
      !challengeRecord ||
      challengeRecord.consumed_at ||
      new Date(challengeRecord.expires_at).getTime() <= Date.now()
    ) {
      return res.status(400).json({
        success: false,
        message: 'Passkey verification challenge is invalid or expired.',
      });
    }

    // Identify the credential returned by the browser.
    const credentialId =
      typeof response.id === 'string'
        ? response.id
        : typeof response.rawId === 'string'
          ? response.rawId
          : null;

    if (!credentialId) {
      return res.status(400).json({
        success: false,
        message: 'No passkey credential was provided.',
      });
    }

    // Restrict credential lookup to the authenticated account.
    const {
      data: storedCredential,
      error: credentialError,
    } = await supabase
      .from('ofa_passkey_credentials')
      .select(
        'credential_id, user_id, public_key, counter, transports'
      )
      .eq('credential_id', credentialId)
      .eq('user_id', userId)
      .maybeSingle();

    if (credentialError || !storedCredential) {
      return res.status(401).json({
        success: false,
        message: 'This passkey is not registered to your account.',
      });
    }

    const storedCounter = Number(storedCredential.counter);

    if (!Number.isSafeInteger(storedCounter) || storedCounter < 0) {
      return res.status(401).json({
        success: false,
        message: 'Invalid stored authenticator counter.',
      });
    }

    // Validate the optional WebAuthn user handle.
    const suppliedUserHandle = response.userHandle;

    if (
      suppliedUserHandle !== undefined &&
      suppliedUserHandle !== null &&
      suppliedUserHandle !== ''
    ) {
      if (
        typeof suppliedUserHandle !== 'string' ||
        !/^[A-Za-z0-9_-]+$/.test(suppliedUserHandle)
      ) {
        return res.status(401).json({
          success: false,
          message: 'Invalid passkey account handle.',
        });
      }

      const decodedUserHandle = Buffer.from(
        suppliedUserHandle,
        'base64url'
      );

      if (
        decodedUserHandle.toString('base64url') !==
        suppliedUserHandle
      ) {
        return res.status(401).json({
          success: false,
          message: 'Invalid passkey account handle.',
        });
      }

      const expectedUserHandle = Buffer.from(
        userId.replace(/-/g, ''),
        'hex'
      );

      if (
        decodedUserHandle.length !== expectedUserHandle.length ||
        !decodedUserHandle.equals(expectedUserHandle)
      ) {
        return res.status(401).json({
          success: false,
          message: 'Passkey account verification failed.',
        });
      }
    }

    // Verify the WebAuthn assertion.
    let verification;

    try {
      verification = await verifyAuthenticationResponse({
        response: response as unknown as AuthenticationResponseJSON,
        expectedChallenge: challengeRecord.challenge,
        expectedOrigin: webauthnConfig.expectedOrigin,
        expectedRPID: webauthnConfig.rpID,
        credential: {
          id: storedCredential.credential_id,
          publicKey: Buffer.from(
            storedCredential.public_key,
            'base64url'
          ),
          counter: storedCounter,
          transports: storedCredential.transports || [],
        },
        requireUserVerification: true,
      });
    } catch (verificationError) {
      console.warn(
        'Email-change passkey verification rejected:',
        getErrorMessage(verificationError)
      );

      return res.status(401).json({
        success: false,
        message: 'Passkey verification failed. Please try again.',
      });
    }

    if (
      !verification.verified ||
      !verification.authenticationInfo ||
      !verification.authenticationInfo.userVerified
    ) {
      return res.status(401).json({
        success: false,
        message: 'Passkey authentication was unsuccessful.',
      });
    }

    const newCounter =
      verification.authenticationInfo.newCounter;

    if (
      !Number.isSafeInteger(newCounter) ||
      newCounter < 0
    ) {
      return res.status(401).json({
        success: false,
        message: 'Invalid authenticator counter.',
      });
    }

    // Generate a short-lived, opaque authorization token.
    const authorizationToken = randomBytes(32).toString(
      'base64url'
    );

    // Only its SHA-256 hash is stored.
    const authorizationTokenHash = createHash('sha256')
      .update(authorizationToken)
      .digest('hex');

    const authorizationExpiresAt = new Date(
      Date.now() + 5 * 60 * 1000
    ).toISOString();

    // Atomically consume the challenge, update the counter,
    // and issue email-change authorization.
    const {
      data: authorizationResult,
      error: authorizationError,
    } = await supabase.rpc(
      'complete_ofa_email_change_authentication',
      {
        p_challenge_id: challengeId,
        p_user_id: userId,
        p_credential_id: storedCredential.credential_id,
        p_new_counter: newCounter,
        p_authorization_token_hash: authorizationTokenHash,
        p_authorization_expires_at: authorizationExpiresAt,
      }
    );

    if (authorizationError) {
      logSupabaseError(
        'Email-change authorization RPC failed:',
        authorizationError
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to complete passkey verification.',
      });
    }

    const result = authorizationResult as {
      status?: string;
    } | null;

    if (result?.status !== 'authorized') {
      return res.status(401).json({
        success: false,
        message: 'Passkey verification authorization failed.',
        code: result?.status || 'AUTHORIZATION_FAILED',
      });
    }

    // Return the raw token once. Never persist it in browser storage.
    return res.status(200).json({
      success: true,
      message: 'Passkey reauthentication successful.',
      authorizationToken,
      expiresAt: authorizationExpiresAt,
    });
  } catch (error) {
    console.error(
      'Email-change passkey verification error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected passkey verification error occurred.',
    });
  }
}

async function vaultPrfTestOptions(req: Request, res: Response) {
  res.setHeader('Cache-Control', 'no-store');

  const userId = req.authUserId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  try {
    const { data: user, error: userError } = await supabase
      .from('ofa_users')
      .select(
        'id, registration_completed_at, disabled_at, email_verified_at, emergency_locked_at'
      )
      .eq('id', userId)
      .maybeSingle();

    if (
      userError ||
      !user ||
      !user.registration_completed_at ||
      user.disabled_at ||
      !user.email_verified_at ||
      user.emergency_locked_at
    ) {
      return res.status(403).json({
        success: false,
        message: 'This account cannot perform Vault passkey verification.',
      });
    }

    const {
      data: credentials,
      error: credentialsError,
    } = await supabase
      .from('ofa_passkey_credentials')
      .select('credential_id, transports')
      .eq('user_id', userId);

    if (credentialsError) {
      logSupabaseError(
        'Vault PRF test credential lookup failed:',
        credentialsError
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to retrieve your registered passkeys.',
      });
    }

    if (!credentials?.length) {
      return res.status(400).json({
        success: false,
        message: 'No registered passkey is available.',
      });
    }

    const options = await generateAuthenticationOptions({
      rpID: webauthnConfig.rpID,
      userVerification: 'required',
      timeout: 60000,
      allowCredentials: credentials.map((credential) => ({
        id: credential.credential_id,
        transports: credential.transports || [],
      })),
    });

    const expiresAt = new Date(
      Date.now() + 5 * 60 * 1000
    ).toISOString();

    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .insert({
        challenge: options.challenge,
        user_id: userId,
        ceremony: 'vault_prf_test',
        expires_at: expiresAt,
      })
      .select('id')
      .single();

    if (challengeError || !challengeRecord) {
      logSupabaseError(
        'Vault PRF test challenge creation failed:',
        challengeError
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to start Vault passkey verification.',
      });
    }

    return res.status(200).json({
      success: true,
      challengeId: challengeRecord.id,
      options,
    });
  } catch (error) {
    console.error(
      'Vault PRF test options error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'Unable to generate Vault passkey verification options.',
    });
  }
}

async function verifyVaultPrfTest(req: Request, res: Response) {
  res.setHeader('Cache-Control', 'no-store');

  const userId = req.authUserId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  const parsed = vaultPrfTestVerifySchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid Vault passkey verification request.',
    });
  }

  const { challengeId, response } = parsed.data;

  try {
    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .select(
        'id, challenge, user_id, ceremony, expires_at, consumed_at'
      )
      .eq('id', challengeId)
      .eq('user_id', userId)
      .eq('ceremony', 'vault_prf_test')
      .maybeSingle();

    if (
      challengeError ||
      !challengeRecord ||
      challengeRecord.consumed_at ||
      new Date(challengeRecord.expires_at).getTime() <= Date.now()
    ) {
      return res.status(400).json({
        success: false,
        message: 'Vault passkey challenge is invalid or expired.',
      });
    }

    const credentialId =
      typeof response.id === 'string'
        ? response.id
        : typeof response.rawId === 'string'
          ? response.rawId
          : null;

    if (!credentialId) {
      return res.status(400).json({
        success: false,
        message: 'No passkey credential was provided.',
      });
    }

    const {
      data: storedCredential,
      error: credentialError,
    } = await supabase
      .from('ofa_passkey_credentials')
      .select(
        'credential_id, user_id, public_key, counter, transports'
      )
      .eq('credential_id', credentialId)
      .eq('user_id', userId)
      .maybeSingle();

    if (credentialError || !storedCredential) {
      return res.status(401).json({
        success: false,
        message: 'This passkey is not registered to your account.',
      });
    }

    const storedCounter = Number(storedCredential.counter);

    if (!Number.isSafeInteger(storedCounter) || storedCounter < 0) {
      return res.status(401).json({
        success: false,
        message: 'Invalid stored authenticator counter.',
      });
    }

    // Validate the optional WebAuthn user handle.
    const suppliedUserHandle = response.userHandle;

    if (
      suppliedUserHandle !== undefined &&
      suppliedUserHandle !== null &&
      suppliedUserHandle !== ''
    ) {
      if (
        typeof suppliedUserHandle !== 'string' ||
        !/^[A-Za-z0-9_-]+$/.test(suppliedUserHandle)
      ) {
        return res.status(401).json({
          success: false,
          message: 'Invalid passkey account handle.',
        });
      }

      const decodedUserHandle = Buffer.from(
        suppliedUserHandle,
        'base64url'
      );

      if (
        decodedUserHandle.toString('base64url') !== suppliedUserHandle
      ) {
        return res.status(401).json({
          success: false,
          message: 'Invalid passkey account handle.',
        });
      }

      const expectedUserHandle = Buffer.from(
        userId.replace(/-/g, ''),
        'hex'
      );

      if (
        decodedUserHandle.length !== expectedUserHandle.length ||
        !decodedUserHandle.equals(expectedUserHandle)
      ) {
        return res.status(401).json({
          success: false,
          message: 'Passkey account verification failed.',
        });
      }
    }

    let verification;

    try {
      verification = await verifyAuthenticationResponse({
        response: response as unknown as AuthenticationResponseJSON,
        expectedChallenge: challengeRecord.challenge,
        expectedOrigin: webauthnConfig.expectedOrigin,
        expectedRPID: webauthnConfig.rpID,
        credential: {
          id: storedCredential.credential_id,
          publicKey: Buffer.from(
            storedCredential.public_key,
            'base64url'
          ),
          counter: storedCounter,
          transports: storedCredential.transports || [],
        },
        requireUserVerification: true,
      });
    } catch (verificationError) {
      console.warn(
        'Vault PRF test passkey verification rejected:',
        getErrorMessage(verificationError)
      );

      return res.status(401).json({
        success: false,
        message: 'Passkey verification failed. Please try again.',
      });
    }

    if (
      !verification.verified ||
      !verification.authenticationInfo ||
      !verification.authenticationInfo.userVerified
    ) {
      return res.status(401).json({
        success: false,
        message: 'Passkey authentication was unsuccessful.',
      });
    }

    const newCounter = verification.authenticationInfo.newCounter;

    if (
      !Number.isSafeInteger(newCounter) ||
      newCounter < 0
    ) {
      return res.status(401).json({
        success: false,
        message: 'Invalid authenticator counter.',
      });
    }

    // Atomically consume the challenge and update the credential counter.
    const {
      data: completionResult,
      error: completionError,
    } = await supabase.rpc('complete_ofa_vault_prf_test', {
      p_challenge_id: challengeId,
      p_user_id: userId,
      p_credential_id: storedCredential.credential_id,
      p_new_counter: newCounter,
    });

    if (completionError) {
      logSupabaseError(
        'Vault PRF test completion RPC failed:',
        completionError
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to complete Vault passkey verification.',
      });
    }

    const result = completionResult as {
      status?: string;
    } | null;

    if (result?.status !== 'verified') {
      return res.status(401).json({
        success: false,
        message: 'Vault passkey verification was unsuccessful.',
        code: result?.status || 'VERIFICATION_FAILED',
      });
    }

    return res.status(200).json({
      success: true,
      message: 'Vault passkey assertion verified.',
    });
  } catch (error) {
    console.error(
      'Vault PRF test verification error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected Vault passkey verification error occurred.',
    });
  }
}

async function vaultAccessOptions(req: Request, res: Response) {
  res.setHeader('Cache-Control', 'no-store');

  const userId = req.authUserId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  const parsed = vaultAccessOptionsSchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid Vault authorization request.',
    });
  }

  const { scope, credentialId } = parsed.data;

  try {
    const { data: user, error: userError } = await supabase
      .from('ofa_users')
      .select(
        'id, registration_completed_at, disabled_at, email_verified_at, emergency_locked_at'
      )
      .eq('id', userId)
      .maybeSingle();

    if (
      userError ||
      !user ||
      !user.registration_completed_at ||
      user.disabled_at ||
      !user.email_verified_at ||
      user.emergency_locked_at
    ) {
      return res.status(403).json({
        success: false,
        message: 'This account cannot access the Vault.',
      });
    }

    const {
      data: credentials,
      error: credentialsError,
    } = await supabase
      .from('ofa_passkey_credentials')
      .select('credential_id, transports')
      .eq('user_id', userId);

    if (credentialsError) {
      logSupabaseError(
        'Vault access credential lookup failed:',
        credentialsError
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to retrieve your registered passkeys.',
      });
    }

    if (!credentials?.length) {
      return res.status(400).json({
        success: false,
        message: 'No registered passkey is available.',
      });
    }

    const selectedCredentials = credentialId
      ? credentials.filter(
          (credential) => credential.credential_id === credentialId
        )
      : credentials;

    if (!selectedCredentials.length) {
      return res.status(400).json({
        success: false,
        message: 'The selected passkey is not registered to this account.',
      });
    }

    const options = await generateAuthenticationOptions({
      rpID: webauthnConfig.rpID,
      userVerification: 'required',
      timeout: 60000,
      allowCredentials: selectedCredentials.map((credential) => ({
  id: credential.credential_id,
  transports: credential.transports || [],
})),
    });

    const expiresAt = new Date(
      Date.now() + 5 * 60 * 1000
    ).toISOString();

    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .insert({
        challenge: options.challenge,
        user_id: userId,
        ceremony: 'vault_access',
        vault_scope: scope,
        expires_at: expiresAt,
      })
      .select('id')
      .single();

    if (challengeError || !challengeRecord) {
      logSupabaseError(
        'Vault access challenge creation failed:',
        challengeError
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to start Vault passkey authorization.',
      });
    }

    return res.status(200).json({
      success: true,
      challengeId: challengeRecord.id,
      options,
    });
  } catch (error) {
    console.error(
      'Vault access options error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'Unable to generate Vault passkey options.',
    });
  }
}

async function verifyVaultAccess(req: Request, res: Response) {
  res.setHeader('Cache-Control', 'no-store');

  const userId = req.authUserId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  const parsed = vaultAccessVerifySchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid Vault passkey verification request.',
    });
  }

  const { challengeId, scope, response } = parsed.data;

  try {
    // Retrieve a challenge bound to this account and requested scope.
    const {
      data: challengeRecord,
      error: challengeError,
    } = await supabase
      .from('ofa_auth_challenges')
      .select(
        'id, challenge, user_id, ceremony, vault_scope, expires_at, consumed_at'
      )
      .eq('id', challengeId)
      .eq('user_id', userId)
      .eq('ceremony', 'vault_access')
      .eq('vault_scope', scope)
      .maybeSingle();

    if (
      challengeError ||
      !challengeRecord ||
      challengeRecord.consumed_at ||
      new Date(challengeRecord.expires_at).getTime() <= Date.now()
    ) {
      return res.status(400).json({
        success: false,
        message: 'Vault authorization challenge is invalid or expired.',
      });
    }

    const credentialId =
      typeof response.id === 'string'
        ? response.id
        : typeof response.rawId === 'string'
          ? response.rawId
          : null;

    if (!credentialId) {
      return res.status(400).json({
        success: false,
        message: 'No passkey credential was provided.',
      });
    }

    const {
      data: storedCredential,
      error: credentialError,
    } = await supabase
      .from('ofa_passkey_credentials')
      .select(
        'credential_id, user_id, public_key, counter, transports'
      )
      .eq('credential_id', credentialId)
      .eq('user_id', userId)
      .maybeSingle();

    if (credentialError || !storedCredential) {
      return res.status(401).json({
        success: false,
        message: 'This passkey is not registered to your account.',
      });
    }

    const storedCounter = Number(storedCredential.counter);

    if (!Number.isSafeInteger(storedCounter) || storedCounter < 0) {
      return res.status(401).json({
        success: false,
        message: 'Invalid stored authenticator counter.',
      });
    }

    // Validate the optional WebAuthn user handle.
    const suppliedUserHandle = response.userHandle;

    if (
      suppliedUserHandle !== undefined &&
      suppliedUserHandle !== null &&
      suppliedUserHandle !== ''
    ) {
      if (
        typeof suppliedUserHandle !== 'string' ||
        !/^[A-Za-z0-9_-]+$/.test(suppliedUserHandle)
      ) {
        return res.status(401).json({
          success: false,
          message: 'Invalid passkey account handle.',
        });
      }

      const decodedUserHandle = Buffer.from(
        suppliedUserHandle,
        'base64url'
      );

      if (
        decodedUserHandle.toString('base64url') !== suppliedUserHandle
      ) {
        return res.status(401).json({
          success: false,
          message: 'Invalid passkey account handle.',
        });
      }

      const expectedUserHandle = Buffer.from(
        userId.replace(/-/g, ''),
        'hex'
      );

      if (
        decodedUserHandle.length !== expectedUserHandle.length ||
        !decodedUserHandle.equals(expectedUserHandle)
      ) {
        return res.status(401).json({
          success: false,
          message: 'Passkey account verification failed.',
        });
      }
    }

    let verification;

    try {
      verification = await verifyAuthenticationResponse({
        response: response as unknown as AuthenticationResponseJSON,
        expectedChallenge: challengeRecord.challenge,
        expectedOrigin: webauthnConfig.expectedOrigin,
        expectedRPID: webauthnConfig.rpID,
        credential: {
          id: storedCredential.credential_id,
          publicKey: Buffer.from(
            storedCredential.public_key,
            'base64url'
          ),
          counter: storedCounter,
          transports: storedCredential.transports || [],
        },
        requireUserVerification: true,
      });
    } catch (verificationError) {
      console.warn(
        'Vault access passkey verification rejected:',
        getErrorMessage(verificationError)
      );

      return res.status(401).json({
        success: false,
        message: 'Passkey verification failed. Please try again.',
      });
    }

    if (
      !verification.verified ||
      !verification.authenticationInfo ||
      !verification.authenticationInfo.userVerified
    ) {
      return res.status(401).json({
        success: false,
        message: 'Passkey authentication was unsuccessful.',
      });
    }

    const newCounter = verification.authenticationInfo.newCounter;

    if (!Number.isSafeInteger(newCounter) || newCounter < 0) {
      return res.status(401).json({
        success: false,
        message: 'Invalid authenticator counter.',
      });
    }

    // Generate a one-time token. Only its hash is stored server-side.
    const authorizationToken = randomBytes(32).toString('base64url');

    const tokenHash = createHash('sha256')
      .update(authorizationToken)
      .digest('hex');

    // Atomically consume the challenge, update the counter,
    // and create the scoped authorization grant.
    const {
      data: completionResult,
      error: completionError,
    } = await supabase.rpc('complete_ofa_vault_access', {
      p_challenge_id: challengeId,
      p_user_id: userId,
      p_credential_id: storedCredential.credential_id,
      p_new_counter: newCounter,
      p_token_hash: tokenHash,
      p_scope: scope,
    });

    if (completionError) {
      logSupabaseError(
        'Vault access completion RPC failed:',
        completionError
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to complete Vault passkey authorization.',
      });
    }

    const result = completionResult as {
      status?: string;
      expires_at?: string;
    } | null;

    if (
      result?.status !== 'authorized' ||
      typeof result.expires_at !== 'string'
    ) {
      return res.status(401).json({
        success: false,
        message: 'Vault passkey authorization was unsuccessful.',
        code: result?.status || 'AUTHORIZATION_FAILED',
      });
    }

    return res.status(200).json({
      success: true,
      authorizationToken,
      credentialId: storedCredential.credential_id,
      scope,
      expiresAt: result.expires_at,
    });
  } catch (error) {
    console.error(
      'Vault access verification error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected Vault authorization error occurred.',
    });
  }
}

async function requestEmailChange(req: Request, res: Response) {
  res.setHeader('Cache-Control', 'no-store');

  const userId = req.authUserId;

  if (!userId) {
    return res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
  }

  const parsed = emailChangeRequestSchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Please provide a valid new email address and passkey authorization.',
    });
  }

  const { newEmail, authorizationToken } = parsed.data;

  try {
    // Hash the short-lived passkey authorization token.
    // The raw token is never stored in the database.
    const authorizationTokenHash = createHash('sha256')
      .update(authorizationToken)
      .digest('hex');

    // Generate an independent email-verification token.
    const verificationToken = randomBytes(32).toString('hex');

    const verificationTokenHash = createHash('sha256')
      .update(verificationToken)
      .digest('hex');

    const verificationExpiresAt = new Date(
      Date.now() + 30 * 60 * 1000
    ).toISOString();

    // Atomically consume passkey authorization and reserve the email.
    const {
      data: rpcData,
      error: rpcError,
    } = await supabase.rpc('start_ofa_email_change', {
      p_user_id: userId,
      p_new_email: newEmail,
      p_token_hash: verificationTokenHash,
      p_expires_at: verificationExpiresAt,
      p_authorization_token_hash: authorizationTokenHash,
    });

    if (rpcError) {
      logSupabaseError(
        'Email-change request RPC failed:',
        rpcError
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to start your email change.',
      });
    }

    const result = rpcData as {
      status?: string;
      oldEmail?: string;
      displayName?: string;
    } | null;

    switch (result?.status) {
      case 'invalid_request':
        return res.status(400).json({
          success: false,
          message: 'The email-change request is invalid.',
        });

      case 'invalid_authorization':
        return res.status(401).json({
          success: false,
          message: 'Your passkey authorization is invalid or expired. Please verify your passkey again.',
        });

      case 'account_unavailable':
        return res.status(403).json({
          success: false,
          message: 'This account cannot change its email address.',
        });

      case 'email_unchanged':
        return res.status(409).json({
          success: false,
          message: 'This is already your current email address.',
        });

      case 'email_unavailable':
        return res.status(409).json({
          success: false,
          message: 'This email address is unavailable.',
        });

      case 'pending':
        break;

      default:
        console.error(
          'Unexpected email-change RPC status:',
          result?.status
        );

        return res.status(500).json({
          success: false,
          message: 'Unable to process your email-change request.',
        });
    }

    // Escape user-controlled content before inserting it into HTML.
    const displayName = String(
      result?.displayName || 'there'
    );

    const safeDisplayName = displayName.replace(
      /[&<>"']/g,
      (character) => {
        const entities: Record<string, string> = {
          '&': '&amp;',
          '<': '&lt;',
          '>': '&gt;',
          '"': '&quot;',
          "'": '&#39;',
        };

        return entities[character] || character;
      }
    );

    const frontendUrl = (
      process.env.FRONTEND_URL || 'http://localhost:3000'
    ).replace(/\/$/, '');

    const verificationUrl =
      `${frontendUrl}/verify-email-change?token=${verificationToken}`;

    try {
      await sendBrevoEmail({
        toEmail: newEmail,
        toName: displayName,
        subject: 'Verify your new Unwind OFA email address',

        htmlContent: `
          <div style="font-family: Arial, sans-serif; line-height: 1.6;">
            <h2>Verify your new email address</h2>

            <p>Hello ${safeDisplayName},</p>

            <p>
              A request was made to change the email address
              associated with your Unwind OFA account.
            </p>

            <p>
              Click the button below to verify your new email address.
              This link expires in 30 minutes.
            </p>

            <p>
              <a
                href="${verificationUrl}"
                style="
                  display: inline-block;
                  padding: 12px 20px;
                  background: #16f5d0;
                  color: #020606;
                  text-decoration: none;
                  border-radius: 6px;
                  font-weight: bold;
                "
              >
                Verify New Email Address
              </a>
            </p>

            <p>
              Your account email will not change until this address
              has been successfully verified.
            </p>

            <p>
              If you did not request this change, you can safely
              ignore this email.
            </p>

            <p>— Unwind OFA Security</p>
          </div>
        `,

        textContent: `
Hello ${displayName},

A request was made to change the email address associated with
your Unwind OFA account.

Verify your new email address using this link:

${verificationUrl}

This link expires in 30 minutes.

Your account email will not change until verification is completed.

If you did not request this change, you can safely ignore this email.

Unwind OFA Security
        `.trim(),
      });
    } catch (emailError) {
      console.error(
        'Email-change verification email delivery failed:',
        getErrorMessage(emailError)
      );

      return res.status(502).json({
        success: false,
        message: 'Your email-change request was reserved, but the verification email could not be delivered. Please restart passkey verification and try again.',
      });
    }

    return res.status(200).json({
      success: true,
      message: 'A verification link has been sent to your new email address.',
    });
  } catch (error) {
    console.error(
      'Email-change request error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected error occurred while requesting your email change.',
    });
  }
}

async function verifyEmailChange(req: Request, res: Response) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Referrer-Policy', 'no-referrer');

  const parsed = emailVerificationSchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      success: false,
      message: 'Invalid email-change verification request.',
    });
  }

  try {
    const tokenHash = createHash('sha256')
      .update(parsed.data.token)
      .digest('hex');

    // Atomically verify the token and update the primary email.
    const {
      data: rpcData,
      error: rpcError,
    } = await supabase.rpc('complete_ofa_email_change', {
      p_token_hash: tokenHash,
    });

    if (rpcError) {
      logSupabaseError(
        'Email-change completion RPC failed:',
        rpcError
      );

      return res.status(500).json({
        success: false,
        message: 'Unable to complete your email change.',
      });
    }

    const result = rpcData as {
      status?: string;
      oldEmail?: string;
      newEmail?: string;
      displayName?: string;
    } | null;

    switch (result?.status) {
      case 'invalid_token':
      case 'invalid_or_expired':
        return res.status(400).json({
          success: false,
          message: 'This email-change verification link is invalid, expired, or already used.',
        });

      case 'account_unavailable':
        return res.status(403).json({
          success: false,
          message: 'This account cannot complete the email change.',
        });

      case 'email_unavailable':
        return res.status(409).json({
          success: false,
          message: 'This email address is no longer available.',
        });

      case 'completed':
        break;

      default:
        console.error(
          'Unexpected email-change completion status:',
          result?.status
        );

        return res.status(500).json({
          success: false,
          message: 'Unable to process your email-change verification.',
        });
    }

    // The database update has succeeded.
    // Notify the previous email address as a security precaution.
    if (result.oldEmail) {
      const displayName = String(
        result.displayName || 'there'
      );

      const safeDisplayName = displayName.replace(
        /[&<>"']/g,
        (character) => {
          const entities: Record<string, string> = {
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#39;',
          };

          return entities[character] || character;
        }
      );

      try {
        await sendBrevoEmail({
          toEmail: result.oldEmail,
          toName: displayName,
          subject: 'Your Unwind OFA email address was changed',

          htmlContent: `
            <div style="font-family: Arial, sans-serif; line-height: 1.6;">
              <h2>Account email address changed</h2>

              <p>Hello ${safeDisplayName},</p>

              <p>
                The email address associated with your Unwind OFA
                account has been successfully changed.
              </p>

              <p>
                If you did not authorize this change, secure your
                account immediately using your available recovery
                methods and contact Unwind OFA support.
              </p>

              <p>
                Your previous email address is no longer associated
                with this account.
              </p>

              <p>— Unwind OFA Security</p>
            </div>
          `,

          textContent: `
Hello ${displayName},

The email address associated with your Unwind OFA account
has been successfully changed.

If you did not authorize this change, secure your account
immediately using your available recovery methods and contact
Unwind OFA support.

Your previous email address is no longer associated with this account.

Unwind OFA Security
          `.trim(),
        });
      } catch (emailError) {
        console.error(
          'Previous email security notification failed:',
          getErrorMessage(emailError)
        );
      }
    }

    return res.status(200).json({
      success: true,
      message: 'Your email address has been changed successfully.',
    });
  } catch (error) {
    console.error(
      'Email-change verification error:',
      getErrorMessage(error)
    );

    return res.status(500).json({
      success: false,
      message: 'An unexpected email-change verification error occurred.',
    });
  }
}

export {
  registerOptions,
  registerVerify,
  verifyEmail,
  loginOptions,
  loginVerify,
  emergencyLock,
  getSession,
  logout,
  startRecovery,
  verifyRecoveryEmail,
  verifyRecoveryCode,
  recoveryAuthenticationOptions,
  verifyRecoveryPasskey,
  recoveryRegistrationOptions,
  verifyRecoveryRegistration,
  completeRecovery,
  listPasskeys,
  renamePasskey,
  revokePasskey,
  addPasskeyOptions,
  verifyAddPasskey,
  listSessions,
  revokeSession,
  revokeAllSessions,
  getSecurityOverview,
  getProfile,
  updateProfile,
  emailChangePasskeyOptions,
  verifyEmailChangePasskey,
  requestEmailChange,
  verifyEmailChange,
  vaultPrfTestOptions,
  verifyVaultPrfTest,
  vaultAccessOptions,
  verifyVaultAccess,
  accountDeletionPasskeyOptions,
  verifyAccountDeletionPasskey,
  deleteAccount,
};