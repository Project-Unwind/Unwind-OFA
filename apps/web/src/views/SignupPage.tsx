'use client';

import { useState, type FormEvent } from 'react';
import Link from 'next/link';
import {
  ArrowLeft,
  ShieldCheck,
  Fingerprint,
  MailCheck,
  CheckCircle2,
  Clock3,
} from 'lucide-react';
import { startRegistration } from '@simplewebauthn/browser';
import './SignupPage.css';

type SignupStep = 'details' | 'passkey' | 'complete';

type RegistrationOptions =
  Parameters<typeof startRegistration>[0]['optionsJSON'];

interface RegistrationState {
  userId: string;
  challengeId: string;
  options: RegistrationOptions;
}

interface RegistrationOptionsResponse {
  success: boolean;
  message?: string;
  userId: string;
  challengeId: string;
  options: RegistrationOptions;
}

interface RegistrationVerifyResponse {
  success: boolean;
  message?: string;
}

function getErrorMessage(error: unknown, fallback: string): string {
  return error instanceof Error ? error.message : fallback;
}

function SignupPage() {
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [step, setStep] = useState<SignupStep>('details');
  const [loading, setLoading] = useState(false);
  const [registration, setRegistration] =
    useState<RegistrationState | null>(null);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const requestRegistrationOptions = async (
    event: FormEvent<HTMLFormElement>
  ): Promise<void> => {
    event.preventDefault();

    setLoading(true);
    setError('');
    setMessage('');

    try {
      const response = await fetch('/api/auth/register/options', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          displayName: fullName.trim(),
          email: email.trim().toLowerCase(),
        }),
      });

      const result =
        (await response.json()) as RegistrationOptionsResponse;

      if (!response.ok || !result.success) {
        throw new Error(
          result.message || 'Unable to start registration.'
        );
      }

      setRegistration({
        userId: result.userId,
        challengeId: result.challengeId,
        options: result.options,
      });

      setStep('passkey');
      setMessage(
        'Your identity is ready. Register a passkey to continue.'
      );
    } catch (requestError: unknown) {
      setError(
        getErrorMessage(
          requestError,
          'Unable to connect to the Unwind OFA server.'
        )
      );
    } finally {
      setLoading(false);
    }
  };

  const registerPasskey = async (): Promise<void> => {
    if (!registration) {
      setError('Registration details are missing. Please try again.');
      return;
    }

    setLoading(true);
    setError('');
    setMessage('');

    try {
      const credential = await startRegistration({
        optionsJSON: registration.options,
      });

      const response = await fetch('/api/auth/register/verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          userId: registration.userId,
          challengeId: registration.challengeId,
          response: credential,
        }),
      });

      const result =
        (await response.json()) as RegistrationVerifyResponse;

      if (!response.ok || !result.success) {
        throw new Error(
          result.message || 'Passkey registration failed.'
        );
      }

      setStep('complete');
      setMessage(
        'Your passkey has been registered successfully. Email verification is now required.'
      );
    } catch (registrationError: unknown) {
      console.error(
        'Passkey registration failed:',
        registrationError
      );

      if (
        registrationError instanceof Error &&
        registrationError.name === 'NotAllowedError'
      ) {
        setError(
          'Passkey registration was cancelled or not allowed. Please try again.'
        );
      } else {
        setError(
          getErrorMessage(
            registrationError,
            'Unable to register your passkey. Please try again.'
          )
        );
      }
    } finally {
      setLoading(false);
    }
  };

  const restartRegistration = (): void => {
    setRegistration(null);
    setStep('details');
    setError('');
    setMessage('');
  };

  return (
    <div className="signup-page">
      <Link href="/" className="signup-back-link">
        <ArrowLeft size={17} />
        Back to home
      </Link>

      <div className="signup-card">
        <Link href="/" className="signup-brand">
          <span className="signup-brand-icon">
            <ShieldCheck size={23} />
          </span>

          <span>
            unwind<span className="signup-brand-highlight">ofa</span>
          </span>
        </Link>

        <div className="signup-heading">
          <span className="signup-eyebrow">
            {step === 'details' && 'PASSWORDLESS REGISTRATION'}
            {step === 'passkey' && 'PASSKEY SECURITY'}
            {step === 'complete' && 'EMAIL VERIFICATION REQUIRED'}
          </span>

          <h1>
            {step === 'details' && (
              <>
                Your security starts <span>here.</span>
              </>
            )}

            {step === 'passkey' && (
              <>
                Secure your <span>identity.</span>
              </>
            )}

            {step === 'complete' && (
              <>
                One more step to <span>secure your account.</span>
              </>
            )}
          </h1>

          <p>
            {step === 'details' &&
              'Create your Unwind OFA identity using your name, email address and a passkey.'}

            {step === 'passkey' &&
              "Register using your device's built-in authentication. Your device may use fingerprint recognition, Face ID, Windows Hello, or another supported screen-lock verification method."}

            {step === 'complete' &&
              'Your Unwind OFA passkey has been successfully registered. Verify your email address to activate your account.'}
          </p>
        </div>

        {step === 'details' && (
          <form
            className="signup-form"
            onSubmit={requestRegistrationOptions}
          >
            <label htmlFor="signup-name">Name</label>

            <input
              id="signup-name"
              type="text"
              placeholder="Your name"
              autoComplete="name"
              minLength={2}
              maxLength={60}
              value={fullName}
              onChange={(event) =>
                setFullName(event.target.value)
              }
              required
            />

            <label htmlFor="signup-email">Email ID</label>

            <input
              id="signup-email"
              type="email"
              placeholder="you@example.com"
              autoComplete="email"
              maxLength={254}
              value={email}
              onChange={(event) =>
                setEmail(event.target.value)
              }
              required
            />

            <label className="signup-terms">
              <input type="checkbox" required />

              <span>
                I agree to the{' '}
                <Link href="/terms">Terms of Service</Link> and{' '}
                <Link href="/privacy">Privacy Policy</Link>.
              </span>
            </label>

            <button
              type="submit"
              className="signup-submit-button"
              disabled={loading}
            >
              {loading
                ? 'Preparing registration...'
                : 'Continue with passkey'}

              <Fingerprint size={18} />
            </button>
          </form>
        )}

        {step === 'passkey' && (
          <div className="signup-success">
            <Fingerprint size={42} />

            <p>
              Your device will securely verify your identity
              using its supported fingerprint, facial recognition,
              or screen-lock authentication.
            </p>

            <button
              type="button"
              className="signup-submit-button"
              onClick={registerPasskey}
              disabled={loading}
            >
              {loading
                ? 'Registering passkey...'
                : 'Register my passkey'}

              <Fingerprint size={18} />
            </button>

            <button
              type="button"
              className="signup-text-button"
              onClick={restartRegistration}
              disabled={loading}
            >
              Start again
            </button>
          </div>
        )}

        {step === 'complete' && (
          <div className="signup-success signup-verification-pending">
            <MailCheck size={46} />

            <h2>Verify your email address</h2>

            <p>
              Your passkey has been successfully registered
              and your public credential has been securely
              saved by Unwind OFA.
            </p>

            <div className="signup-verification-email">
              <span>Email verification link sent to</span>
              <strong>{email.trim().toLowerCase()}</strong>
            </div>

            <div className="signup-verification-status">
              <div>
                <CheckCircle2 size={19} />
                <span>Passkey registered successfully</span>
              </div>

              <div>
                <Clock3 size={19} />
                <span>Email verification pending</span>
              </div>
            </div>

            <div className="signup-verification-instructions">
              <MailCheck size={24} />

              <p>
                Check your inbox and open the verification
                link sent by Unwind OFA. You must verify your
                email address before signing in to your account.
              </p>
            </div>

            <p className="signup-verification-note">
              If you cannot find the email, check your spam
              or junk folder.
            </p>

            <Link
              href="/"
              className="signup-text-button"
            >
              Back to home
            </Link>
          </div>
        )}

        {error && (
          <p
            className="signup-message signup-message-error"
            role="alert"
          >
            {error}
          </p>
        )}

        {message && step !== 'complete' && (
          <p className="signup-message" role="status">
            {message}
          </p>
        )}

        {step !== 'complete' && (
          <p className="signup-switch">
            Already have an account?{' '}
            <Link href="/login">Sign in</Link>
          </p>
        )}

        <div className="signup-security-note">
          <ShieldCheck size={16} />

          <span>
            One identity. A more secure Unwind ecosystem.
          </span>
        </div>
      </div>

      <p className="signup-footer">
        &copy; 2026 Unwind OFA. Built for a safer digital life.
      </p>
    </div>
  );
}

export default SignupPage;