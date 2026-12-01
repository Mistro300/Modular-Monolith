import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  output: 'export',
  trailingSlash: true,
  reactStrictMode: true,
  images: {
    unoptimized: true,
  },
  transpilePackages: ['@vulnops/shared-types', '@vulnops/cvss-engine'],
  serverExternalPackages: ['isomorphic-dompurify', 'jsdom'],
};

export default nextConfig;
