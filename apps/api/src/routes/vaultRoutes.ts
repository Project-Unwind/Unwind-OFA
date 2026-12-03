import express from 'express';
import rateLimit from 'express-rate-limit';

import {
  createVault,
  getVault,
  createVaultRecord,
  getVaultRecords,
} from '../controllers/vaultController';

import {
  requireAuthenticatedSession,
} from '../middleware/authMiddleware';

import {
  requireVaultTrustedOrigin,
} from '../middleware/vaultOriginMiddleware';

const router = express.Router();

const vaultCreateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many vault creation attempts. Please try again later.',
  },
});

const vaultAccessLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many vault requests. Please try again later.',
  },
});

const vaultRecordWriteLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many vault record creation attempts. Please try again later.',
  },
});

// Create a vault.
router.post(
  '/',
  requireVaultTrustedOrigin,
  vaultCreateLimiter,
  requireAuthenticatedSession,
  createVault
);

// Retrieve the authenticated user's vault.
router.get(
  '/',
  requireVaultTrustedOrigin,
  vaultAccessLimiter,
  requireAuthenticatedSession,
  getVault
);

// Create an encrypted credential record.
router.post(
  '/records',
  requireVaultTrustedOrigin,
  vaultRecordWriteLimiter,
  requireAuthenticatedSession,
  createVaultRecord
);

// List encrypted credential records.
router.get(
  '/records',
  requireVaultTrustedOrigin,
  vaultAccessLimiter,
  requireAuthenticatedSession,
  getVaultRecords
);

export default router;