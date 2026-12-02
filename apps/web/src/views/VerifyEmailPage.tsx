'use client';

import { useRef, useState, Suspense } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import {
  ShieldCheck,
  CheckCircle2,
  AlertCircle,
  LoaderCircle,
} from 'lucide-react';

import './VerifyEmailPage.css';

type VerificationStatus =
  | 'ready'
  | 'loading'
  | 'success'
  | 'error';

interface VerificationResponse {
  success: boolean;
  message?: string;
}

function getErrorMessage(error: unknown): string {
  return error instanceof Error
    ? error.message
    : 'Unable to verify your email address. Please try again.';
}

function VerifyEmailContent() {
  const searchParams = useSearchParams();
  const token = searchParams.get('token');

  const [status, setStatus] = useState<VerificationStatus>(
    token ? 'ready' : 'error'
  );

  const [message, setMessage] = useState(
    token
      ? 'Your email verification link is ready. Select the button below to verify your email address.'
      : 'The verification link is missing its token.'
  );

  const verificationStarted = useRef(false);

  async function handleVerification(): Promise<void> {
    if (!token || verificationStarted.current) {
      return;
    }

    verificationStarted.current = true;
    setStatus('loading');
    setMessage('Verifying your email address...');

    // Remove the token from the address bar before submitting it.
    window.history.replaceState(
      window.history.state,
      '',
      window.location.pathname
    );

    try {
      const response = await fetch('/api/auth/verify-email', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        cache: 'no-store',
        referrerPolicy: 'no-referrer',
        body: JSON.stringify({ token }),
      });

      const result =
        (await response.json()) as VerificationResponse;

      if (!response.ok || !result.success) {
        throw new Error(
          result.message || 'Email verification failed.'
        );
      }

      setStatus('success');
      setMessage(
        result.message ??
          'Your email has been verified successfully.'
      );
    } catch (error: unknown) {
      setStatus('error');
      setMessage(getErrorMessage(error));
    }
  }

  return (
    <main className="verify-email-page">
      <section className="verify-email-card">
        <Link href="/" className="verify-email-brand">
          <span className="verify-email-brand-icon">
            <ShieldCheck size={23} />
          </span>

          <span>
            unwind<span>ofa</span>
          </span>
        </Link>

        <div className={`verify-email-status ${status}`}>
          {status === 'loading' && <LoaderCircle size={42} />}
          {status === 'success' && <CheckCircle2 size={42} />}
          {status === 'error' && <AlertCircle size={42} />}
          {status === 'ready' && <ShieldCheck size={42} />}
        </div>

        <div className="verify-email-heading">
          <span className="verify-email-eyebrow">
            EMAIL SECURITY
          </span>

          <h1>
            {status === 'ready' && 'Verify your email'}
            {status === 'loading' && 'Verifying your email'}
            {status === 'success' && 'Email verified'}
            {status === 'error' && 'Verification unsuccessful'}
          </h1>

          <p>{message}</p>
        </div>

        {status === 'ready' && (
          <button
            type="button"
            className="verify-email-button"
            onClick={() => void handleVerification()}
          >
            Verify Email
          </button>
        )}

        {status === 'loading' && (
          <button
            type="button"
            className="verify-email-button"
            disabled
          >
            Verifying...
          </button>
        )}

        {status === 'success' && (
          <Link href="/login" className="verify-email-button">
            Continue to sign in
          </Link>
        )}

        {status === 'error' && (
          <Link href="/login" className="verify-email-button">
            Continue to sign in
          </Link>
        )}

        <p className="verify-email-footer">
          One identity. A more secure Unwind ecosystem.
        </p>
      </section>
    </main>
  );
}

export default function VerifyEmailPage() {
  return (
    <Suspense
      fallback={
        <main className="verify-email-page">
          <section className="verify-email-card">
            Loading email verification...
          </section>
        </main>
      }
    >
      <VerifyEmailContent />
    </Suspense>
  );
}