import { createHash } from 'node:crypto';

import type {
  Request,
  Response,
  NextFunction,
} from 'express';

import { supabase } from '../config/supabase';

const isProduction = process.env.NODE_ENV === 'production';

const SESSION_COOKIE_NAME = isProduction
  ? '__Host-ofa_session'
  : 'ofa_session';

declare global {
  namespace Express {
    interface Request {
      authUserId?: string;
    }
  }
}

function getSessionToken(req: Request): string | null {
  const cookies = (req.headers.cookie || '').split(';');

  const sessionCookie = cookies.find((cookie) =>
    cookie.trim().startsWith(`${SESSION_COOKIE_NAME}=`)
  );

  if (!sessionCookie) {
    return null;
  }

  try {
    const token = decodeURIComponent(
      sessionCookie.trim().slice(SESSION_COOKIE_NAME.length + 1)
    );

    return /^[A-Za-z0-9_-]{43}$/.test(token)
      ? token
      : null;
  } catch {
    return null;
  }
}

export async function requireAuthenticatedSession(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  const sessionToken = getSessionToken(req);

  if (!sessionToken) {
    res.status(401).json({
      success: false,
      message: 'Authentication is required.',
    });
    return;
  }

  try {
    const sessionTokenHash = createHash('sha256')
      .update(sessionToken)
      .digest('hex');

    const { data: session, error: sessionError } = await supabase
      .from('ofa_sessions')
      .select('id, user_id, expires_at, revoked_at')
      .eq('token_hash', sessionTokenHash)
      .maybeSingle();

    // Database errors must not be reported as invalid sessions.
    if (sessionError) {
      console.error(
        'Authentication session lookup failed:',
        sessionError
      );

      res.status(503).json({
        success: false,
        message: 'Authentication service is temporarily unavailable. Please try again.',
      });
      return;
    }

    // Missing, revoked, or expired sessions are authentication failures.
    if (
      !session ||
      session.revoked_at ||
      !Number.isFinite(new Date(session.expires_at).getTime()) ||
      new Date(session.expires_at).getTime() <= Date.now()
    ) {
      res.status(401).json({
        success: false,
        message: 'Your session is invalid or has expired. Please sign in again.',
      });
      return;
    }

    const { data: user, error: userError } = await supabase
      .from('ofa_users')
      .select(
        'id, registration_completed_at, disabled_at, email_verified_at, emergency_locked_at'
      )
      .eq('id', session.user_id)
      .maybeSingle();

    // A failed account lookup is an infrastructure failure.
    if (userError) {
      console.error(
        'Authentication user lookup failed:',
        userError
      );

      res.status(503).json({
        success: false,
        message: 'Authentication service is temporarily unavailable. Please try again.',
      });
      return;
    }

    // Account eligibility failures should invalidate the session.
    if (
      !user ||
      !user.registration_completed_at ||
      user.disabled_at ||
      !user.email_verified_at ||
      user.emergency_locked_at
    ) {
      const { error: revokeError } = await supabase
        .from('ofa_sessions')
        .update({
          revoked_at: new Date().toISOString(),
        })
        .eq('id', session.id)
        .is('revoked_at', null);

      if (revokeError) {
        console.error(
          'Unable to revoke ineligible account session:',
          revokeError
        );

        res.status(503).json({
          success: false,
          message: 'Unable to validate account security status. Please try again.',
        });
        return;
      }

      res.status(401).json({
        success: false,
        message: 'Your account is not available for this operation.',
      });
      return;
    }

    req.authUserId = user.id;

    next();
  } catch (error) {
    console.error('Authentication middleware error:', error);

    res.status(503).json({
      success: false,
      message: 'Authentication service is temporarily unavailable. Please try again.',
    });
  }
}