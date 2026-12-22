export default defineNuxtConfig({
  compatibilityDate: '2026-12-01',
  devtools: { enabled: false },
  nitro: {
    externals: {
      external: ['@prisma/client', '.prisma/client']
    }
  },
  runtimeConfig: {
    difyApiUrl: process.env.DIFY_API_URL || '',
    difyApiKey: process.env.DIFY_API_KEY || '',
    difyMode: process.env.DIFY_MODE || 'workflow',
    adminAllowlistIps: process.env.ADMIN_ALLOWLIST_IPS || '127.0.0.1,::1',
    cronSecret: process.env.CRON_SECRET || 'change-me-on-aapanel',
    tempBlockMinutes: Number(process.env.TEMP_BLOCK_MINUTES || 30),
    dashboardAllowlistOnly: process.env.DASHBOARD_ALLOWLIST_ONLY === 'true',
    trustCfConnectingIp: process.env.TRUST_CF_CONNECTING_IP === 'true',
    googleMapsApiKey: process.env.GOOGLE_MAPS_API_KEY || '',
    databaseUrl: process.env.DATABASE_URL || '',
    public: {
      appName: 'Light Shield · 光之協定伺服器防護中心',
      protocolVersion: '0.2.0',
      nuxtVersion: '4.7.1'
    }
  }
})
