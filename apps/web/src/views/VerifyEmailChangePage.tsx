'use client';

import { useEffect, useRef, useState, Suspense } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import {
  ShieldCheck,
  CheckCircle2,
  AlertCircle,
  LoaderCircle,
} from 'lucide-react';

import './VerifyEmailChangePage.css';

type VerificationStatus = 'loading' | 'success' | 'error';

interface VerificationResponse {
  success: boolean;
  message?: string;
}

function getErrorMessage(error: unknown): string {
  return error instanceof Error
    ? error.message
    : 'Unable to verify your new email address. Please try again.';
}

function VerifyEmailChangeContent() {
  const searchParams = useSearchParams();
  const token = searchParams.get('token');

  const [status, setStatus] =
    useState<VerificationStatus>('loading');

  const [message, setMessage] = useState(
    'Verifying your new email address...'
  );

  const verificationStarted = useRef(false);

  useEffect(() => {
    async function verifyEmailChange(): Promise<void> {
      if (!token) {
        setStatus('error');
        setMessage(
          'The email-change verification link is missing its token.'
        );
        return;
      }

      if (verificationStarted.current) {
        return;
      }

      verificationStarted.current = true;

      // Remove the verification token from the address bar
      // before making the API request.
      window.history.replaceState(
        window.history.state,
        '',
        window.location.pathname
      );

      try {
        const response = await fetch(
          '/api/auth/email-change/verify',
          {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
            },
            cache: 'no-store',
            referrerPolicy: 'no-referrer',
            body: JSON.stringify({ token }),
          }
        );

        const result =
          (await response.json()) as VerificationResponse;

        if (!response.ok || !result.success) {
          throw new Error(
            result.message || 'Email-change verification failed.'
          );
        }

        setStatus('success');
        setMessage(
          result.message ||
          'Your email address has been changed successfully.'
        );
      } catch (error: unknown) {
        setStatus('error');
        setMessage(getErrorMessage(error));
      }
    }

    void verifyEmailChange();
  }, [token]);

  return (
    <main className="verify-email-change-page">
      <section className="verify-email-change-card">
        <Link
          href="/"
          className="verify-email-change-brand"
        >
          <span className="verify-email-change-brand-icon">
            <ShieldCheck size={23} />
          </span>

          <span>
            unwind<span>ofa</span>
          </span>
        </Link>

        <div className={`verify-email-change-status ${status}`}>
          {status === 'loading' && <LoaderCircle size={42} />}
          {status === 'success' && <CheckCircle2 size={42} />}
          {status === 'error' && <AlertCircle size={42} />}
        </div>

        <div className="verify-email-change-heading">
          <span className="verify-email-change-eyebrow">
            EMAIL CHANGE SECURITY
          </span>

          <h1>
            {status === 'loading' && 'Updating your email'}
            {status === 'success' && 'Email address updated'}
            {status === 'error' && 'Verification unsuccessful'}
          </h1>

          <p>{message}</p>
        </div>

        {status !== 'loading' && (
          <Link
            href="/login"
            className="verify-email-change-button"
          >
            Continue to sign in
          </Link>
        )}

        <p className="verify-email-change-footer">
          One identity. A more secure Unwind ecosystem.
        </p>
      </section>
    </main>
  );
}

export default function VerifyEmailChangePage() {
  return (
    <Suspense
      fallback={
        <main className="verify-email-change-page">
          <section className="verify-email-change-card">
            Verifying your new email address...
          </section>
        </main>
      }
    >
      <VerifyEmailChangeContent />
    </Suspense>
  );
}