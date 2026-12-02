/** @type {import('next').NextConfig} */

const apiInternalUrl =
  process.env.API_INTERNAL_URL || 'http://127.0.0.1:4000';

const parsedApiUrl = new URL(apiInternalUrl);

if (
  parsedApiUrl.pathname !== '/' ||
  parsedApiUrl.search ||
  parsedApiUrl.hash
) {
  throw new Error(
    'API_INTERNAL_URL must contain only the API server origin.'
  );
}

const nextConfig = {
  async rewrites() {
    return [
      {
        source: '/api/:path*',
        destination: `${parsedApiUrl.origin}/api/:path*`,
      },
    ];
  },
};

export default nextConfig;