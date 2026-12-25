import 'dotenv/config';
import { createRemoteJWKSet } from 'jose';
import { loadConfig } from './config.js';
import { createBillingApp } from './billing/app.js';

const config = loadConfig();
const jwksUrl = new URL(config.jwksUrl);
const jwks = createRemoteJWKSet(jwksUrl);
const app = createBillingApp({ jwks, issuer: config.issuer, audience: 'billing' });

const server = app.listen(config.billingPort, '0.0.0.0', () => {
  console.log(`[billing] listening on port ${config.billingPort}`);
});

function shutdown(signal: string): void {
  console.log(`[billing] received ${signal}, shutting down`);
  server.close(() => process.exit(0));
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
