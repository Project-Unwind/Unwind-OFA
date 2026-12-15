import express, {
  type Request,
  type Response,
  type NextFunction,
} from 'express';

import rateLimit from 'express-rate-limit';

import {
  registerOptions,
  registerVerify,
  verifyEmail,
  loginOptions,
  loginVerify,
  getSession,
  logout,
  startRecovery,
  verifyRecoveryEmail,
  verifyRecoveryCode,
  emergencyLock,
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
} from '../controllers/authController';

import { requireAuthenticatedSession } from '../middleware/authMiddleware';

const router = express.Router();

const TRUSTED_FRONTEND_ORIGIN = new URL(
  process.env.FRONTEND_URL || 'http://localhost:3000'
).origin;

// Reject requests from untrusted origins.
function requireTrustedOrigin(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const requestOrigin = req.get('origin');
  const referer = req.get('referer');

  let refererOrigin: string | null = null;

  if (referer) {
    try {
      refererOrigin = new URL(referer).origin;
    } catch {
      refererOrigin = null;
    }
  }

  const isTrusted =
    requestOrigin === TRUSTED_FRONTEND_ORIGIN ||
    (!requestOrigin && refererOrigin === TRUSTED_FRONTEND_ORIGIN);

  if (!isTrusted) {
    res.status(403).json({
      success: false,
      message: 'Request origin is not allowed.',
    });
    return;
  }

  next();
}

// Registration rate limiters
const registrationOptionsLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many registration attempts. Please try again later.',
  },
});

const registrationVerifyLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many verification attempts. Please try again later.',
  },
});

const emailVerificationLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
});

router.post(
  '/verify-email',
  emailVerificationLimiter,
  verifyEmail
);

// Login rate limiters
const loginOptionsLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many sign-in attempts. Please try again later.',
  },
});

const loginVerifyLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many verification attempts. Please try again later.',
  },
});

// Emergency lock
const emergencyLockLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
});

// Passkey management rate limiters
const passkeyRenameLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many passkey rename attempts. Please try again later.',
  },
});

const passkeyRevokeLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many passkey revocation attempts. Please try again later.',
  },
});

const addPasskeyOptionsLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many passkey registration attempts. Please try again later.',
  },
});

const addPasskeyVerifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many passkey verification attempts. Please try again later.',
  },
});

// Emergency lock
router.post(
  '/emergency-lock',
  requireTrustedOrigin,
  emergencyLockLimiter,
  emergencyLock
);

// Registration
router.post(
  '/register/options',
  requireTrustedOrigin,
  registrationOptionsLimiter,
  registerOptions
);

router.post(
  '/register/verify',
  requireTrustedOrigin,
  registrationVerifyLimiter,
  registerVerify
);

// Passkey sign-in
router.post(
  '/login/options',
  requireTrustedOrigin,
  loginOptionsLimiter,
  loginOptions
);

router.post(
  '/login/verify',
  requireTrustedOrigin,
  loginVerifyLimiter,
  loginVerify
);

// Session management
router.get('/session', getSession);

router.post(
  '/logout',
  requireTrustedOrigin,
  logout
);

const sessionManagementLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many session management requests. Please try again later.',
  },
});

router.get(
  '/sessions',
  requireTrustedOrigin,
  sessionManagementLimiter,
  requireAuthenticatedSession,
  listSessions
);

router.delete(
  '/sessions/:sessionId',
  requireTrustedOrigin,
  sessionManagementLimiter,
  requireAuthenticatedSession,
  revokeSession
);

router.delete(
  '/sessions',
  requireTrustedOrigin,
  sessionManagementLimiter,
  requireAuthenticatedSession,
  revokeAllSessions
);

// Recovery rate limiters
const recoveryStartLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
});

const recoveryVerifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
});

const recoveryCodeVerifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
});

const recoveryAuthenticationOptionsLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
});

const recoveryAuthenticationVerifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
});

const recoveryRegistrationOptionsLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
});

const recoveryRegistrationVerifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
});

const recoveryCompletionLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
});

// Vault PRF test rate limiters
const vaultPrfTestOptionsLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many Vault passkey test attempts. Please try again later.',
  },
});

const vaultPrfTestVerifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many Vault passkey verification attempts. Please try again later.',
  },
});

// Vault access authorization rate limiters
const vaultAccessOptionsLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many Vault authorization attempts. Please try again later.',
  },
});

const vaultAccessVerifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many Vault passkey verification attempts. Please try again later.',
  },
});

// Email change rate limiters
const emailChangePasskeyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many passkey verification attempts. Please try again later.',
  },
});

const emailChangeRequestLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many email-change requests. Please try again later.',
  },
});

// Account deletion rate limiters
const accountDeletionPasskeyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many account deletion verification attempts. Please try again later.',
  },
});

const accountDeletionLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 3,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many account deletion requests. Please try again later.',
  },
});

// Vault PRF test
router.post(
  '/vault/passkey/prf/options',
  requireTrustedOrigin,
  vaultPrfTestOptionsLimiter,
  requireAuthenticatedSession,
  vaultPrfTestOptions
);

router.post(
  '/vault/passkey/prf/verify',
  requireTrustedOrigin,
  vaultPrfTestVerifyLimiter,
  requireAuthenticatedSession,
  verifyVaultPrfTest
);

// Vault passkey access authorization
router.post(
  '/vault/passkey/access/options',
  requireTrustedOrigin,
  vaultAccessOptionsLimiter,
  requireAuthenticatedSession,
  vaultAccessOptions
);

router.post(
  '/vault/passkey/access/verify',
  requireTrustedOrigin,
  vaultAccessVerifyLimiter,
  requireAuthenticatedSession,
  verifyVaultAccess
);

// Email-change passkey reauthentication
router.post(
  '/email-change/passkey/options',
  requireTrustedOrigin,
  emailChangePasskeyLimiter,
  requireAuthenticatedSession,
  emailChangePasskeyOptions
);

router.post(
  '/email-change/passkey/verify',
  requireTrustedOrigin,
  emailChangePasskeyLimiter,
  requireAuthenticatedSession,
  verifyEmailChangePasskey
);

router.post(
  '/email-change/request',
  requireTrustedOrigin,
  emailChangeRequestLimiter,
  requireAuthenticatedSession,
  requestEmailChange
);

router.post(
  '/email-change/verify',
  requireTrustedOrigin,
  emailVerificationLimiter,
  verifyEmailChange
);

// Account deletion
router.post(
  '/account-deletion/passkey/options',
  requireTrustedOrigin,
  accountDeletionPasskeyLimiter,
  requireAuthenticatedSession,
  accountDeletionPasskeyOptions
);

router.post(
  '/account-deletion/passkey/verify',
  requireTrustedOrigin,
  accountDeletionPasskeyLimiter,
  requireAuthenticatedSession,
  verifyAccountDeletionPasskey
);

router.delete(
  '/account',
  requireTrustedOrigin,
  accountDeletionLimiter,
  requireAuthenticatedSession,
  deleteAccount
);

// Recovery routes
router.post(
  '/recovery/passkey/options',
  requireTrustedOrigin,
  recoveryAuthenticationOptionsLimiter,
  recoveryAuthenticationOptions
);

router.post(
  '/recovery/passkey/verify',
  requireTrustedOrigin,
  recoveryAuthenticationVerifyLimiter,
  verifyRecoveryPasskey
);

router.post(
  '/recovery/start',
  requireTrustedOrigin,
  recoveryStartLimiter,
  startRecovery
);

router.post(
  '/recovery/verify-email',
  requireTrustedOrigin,
  recoveryVerifyLimiter,
  verifyRecoveryEmail
);

router.post(
  '/recovery/code/verify',
  requireTrustedOrigin,
  recoveryCodeVerifyLimiter,
  verifyRecoveryCode
);

router.post(
  '/recovery/replacement-passkey/options',
  requireTrustedOrigin,
  recoveryRegistrationOptionsLimiter,
  recoveryRegistrationOptions
);

router.post(
  '/recovery/replacement-passkey/verify',
  requireTrustedOrigin,
  recoveryRegistrationVerifyLimiter,
  verifyRecoveryRegistration
);

router.post(
  '/recovery/complete',
  requireTrustedOrigin,
  recoveryCompletionLimiter,
  completeRecovery
);

// Passkey management
router.get(
  '/passkeys',
  requireTrustedOrigin,
  sessionManagementLimiter,
  requireAuthenticatedSession,
  listPasskeys
);

router.patch(
  '/passkeys/:credentialId',
  requireTrustedOrigin,
  passkeyRenameLimiter,
  requireAuthenticatedSession,
  renamePasskey
);

router.delete(
  '/passkeys/:credentialId',
  requireTrustedOrigin,
  passkeyRevokeLimiter,
  requireAuthenticatedSession,
  revokePasskey
);

router.post(
  '/passkeys/add/options',
  requireTrustedOrigin,
  addPasskeyOptionsLimiter,
  requireAuthenticatedSession,
  addPasskeyOptions
);

router.post(
  '/passkeys/add/verify',
  requireTrustedOrigin,
  addPasskeyVerifyLimiter,
  requireAuthenticatedSession,
  verifyAddPasskey
);

// Profile
router.get(
  '/profile',
  requireTrustedOrigin,
  sessionManagementLimiter,
  requireAuthenticatedSession,
  getProfile
);

router.patch(
  '/profile',
  requireTrustedOrigin,
  sessionManagementLimiter,
  requireAuthenticatedSession,
  updateProfile
);

// Security overview
router.get(
  '/security-overview',
  requireTrustedOrigin,
  sessionManagementLimiter,
  requireAuthenticatedSession,
  getSecurityOverview
);

export default router;