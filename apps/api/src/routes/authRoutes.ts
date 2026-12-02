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
  accountDeletionPasskeyOptions,
  verifyAccountDeletionPasskey,
  deleteAccount,
} from '../controllers/authController';

import { requireAuthenticatedSession } from '../middleware/authMiddleware';

const router = express.Router();

const TRUSTED_FRONTEND_ORIGIN = new URL(
  process.env.FRONTEND_URL || 'http://localhost:3000'
).origin;

// Reject cookie-authenticated requests from untrusted origins.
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

router.post(
  '/emergency-lock',
  requireTrustedOrigin,
  emergencyLockLimiter,
  emergencyLock
);

// Registration
router.post(
  '/register/options',
  registrationOptionsLimiter,
  registerOptions
);

router.post(
  '/register/verify',
  registrationVerifyLimiter,
  registerVerify
);

// Passkey sign-in
router.post(
  '/login/options',
  loginOptionsLimiter,
  loginOptions
);

router.post(
  '/login/verify',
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
  requireAuthenticatedSession,
  sessionManagementLimiter,
  listSessions
);

router.delete(
  '/sessions/:sessionId',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  sessionManagementLimiter,
  revokeSession
);

router.delete(
  '/sessions',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  sessionManagementLimiter,
  revokeAllSessions
);

router.post(
  '/logout',
  requireTrustedOrigin,
  logout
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

// Email-change passkey reauthentication
router.post(
  '/email-change/passkey/options',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  emailChangePasskeyLimiter,
  emailChangePasskeyOptions
);

router.post(
  '/email-change/passkey/verify',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  emailChangePasskeyLimiter,
  verifyEmailChangePasskey
);

router.post(
  '/email-change/request',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  emailChangeRequestLimiter,
  requestEmailChange
);

router.post(
  '/email-change/verify',
  requireTrustedOrigin,
  emailVerificationLimiter,
  verifyEmailChange
);

router.post(
  '/account-deletion/passkey/options',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  accountDeletionPasskeyLimiter,
  accountDeletionPasskeyOptions
);

router.post(
  '/account-deletion/passkey/verify',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  accountDeletionPasskeyLimiter,
  verifyAccountDeletionPasskey
);

router.delete(
  '/account',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  accountDeletionLimiter,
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
  requireAuthenticatedSession,
  listPasskeys
);

router.patch(
  '/passkeys/:credentialId',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  passkeyRenameLimiter,
  renamePasskey
);

router.delete(
  '/passkeys/:credentialId',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  passkeyRevokeLimiter,
  revokePasskey
);

router.post(
  '/passkeys/add/options',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  addPasskeyOptionsLimiter,
  addPasskeyOptions
);

router.post(
  '/passkeys/add/verify',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  addPasskeyVerifyLimiter,
  verifyAddPasskey
);

router.get(
  '/profile',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  sessionManagementLimiter,
  getProfile
);

router.patch(
  '/profile',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  sessionManagementLimiter,
  updateProfile
);

router.get(
  '/security-overview',
  requireTrustedOrigin,
  requireAuthenticatedSession,
  sessionManagementLimiter,
  getSecurityOverview
);

export default router;