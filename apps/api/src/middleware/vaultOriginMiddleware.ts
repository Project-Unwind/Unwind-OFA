import type {
  Request,
  Response,
  NextFunction,
} from 'express';

const TRUSTED_FRONTEND_ORIGIN = new URL(
  process.env.FRONTEND_URL || 'http://localhost:3000'
).origin;

/**
 * Protect Vault operations against untrusted browser origins.
 */
export function requireVaultTrustedOrigin(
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
    (
      !requestOrigin &&
      refererOrigin === TRUSTED_FRONTEND_ORIGIN
    );

  if (!isTrusted) {
    res.status(403).json({
      success: false,
      message: 'Request origin is not allowed.',
    });

    return;
  }

  next();
}