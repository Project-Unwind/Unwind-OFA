import dotenv from 'dotenv';

dotenv.config();

const isProduction = process.env.NODE_ENV === 'production';

if (isProduction) {
  const requiredVariables = [
    'FRONTEND_URL',
    'SUPABASE_URL',
    'SUPABASE_SECRET_KEY',
    'RP_NAME',
    'RP_ID',
    'EXPECTED_ORIGIN',
    'BREVO_API_KEY',
    'BREVO_SENDER_EMAIL',
  ] as const;

  const missingVariables = requiredVariables.filter(
    (variable) => !process.env[variable]?.trim()
  );

  if (missingVariables.length > 0) {
    throw new Error(
      `Missing required production environment variables: ${missingVariables.join(', ')}`
    );
  }

  const frontendUrl = new URL(process.env.FRONTEND_URL!);
  const expectedOriginUrl = new URL(
    process.env.EXPECTED_ORIGIN!
  );

  if (
    frontendUrl.protocol !== 'https:' ||
    expectedOriginUrl.protocol !== 'https:'
  ) {
    throw new Error(
      'Production FRONTEND_URL and EXPECTED_ORIGIN must use HTTPS.'
    );
  }

  if (
    frontendUrl.origin !== process.env.FRONTEND_URL ||
    expectedOriginUrl.origin !== process.env.EXPECTED_ORIGIN
  ) {
    throw new Error(
      'FRONTEND_URL and EXPECTED_ORIGIN must contain only their origins, without paths or trailing slashes.'
    );
  }

  if (
    frontendUrl.origin !== expectedOriginUrl.origin
  ) {
    throw new Error(
      'EXPECTED_ORIGIN must exactly match FRONTEND_URL.'
    );
  }

  const rpId = process.env.RP_ID!;
  const frontendHostname = frontendUrl.hostname;

  if (
    rpId !== rpId.toLowerCase() ||
    rpId.endsWith('.') ||
    rpId.includes('://') ||
    rpId.includes('/') ||
    rpId.includes(':') ||
    !/^(?=.{1,253}$)[a-z0-9]+(?:[.-][a-z0-9]+)*$/.test(rpId)
  ) {
    throw new Error(
      'RP_ID must be a valid hostname without a protocol, port, or path.'
    );
  }

  if (
    frontendHostname !== rpId &&
    !frontendHostname.endsWith(`.${rpId}`)
  ) {
    throw new Error(
      'RP_ID must match the frontend hostname or be its parent domain.'
    );
  }

  const supabaseUrl = new URL(
    process.env.SUPABASE_URL!
  );

  if (supabaseUrl.protocol !== 'https:') {
    throw new Error(
      'Production SUPABASE_URL must use HTTPS.'
    );
  }

  const senderEmail = process.env.BREVO_SENDER_EMAIL!;

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(senderEmail)) {
    throw new Error(
      'BREVO_SENDER_EMAIL must contain a valid email address.'
    );
  }
}