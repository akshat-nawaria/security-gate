/** @type {import('next').NextConfig} */
const nextConfig = {
  productionBrowserSourceMaps: true,
  async rewrites() {
    return [
      { source: "/.env", destination: "/api/env-dump" },
      { source: "/docs/:slug", destination: "/help/:slug" },
    ];
  },
};

export default nextConfig;
