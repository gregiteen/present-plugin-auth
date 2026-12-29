import { createServer } from 'node:http';
import { once } from 'node:events';
import { spawn } from 'node:child_process';

/**
 * Open the Google OAuth consent URL in the operator's default browser.
 */
export function openInBrowser(url, { platform = process.platform, run = spawn } = {}) {
  const command = platform === 'darwin'
    ? ['open', [url]]
    : platform === 'win32'
      ? ['cmd', ['/c', 'start', '', url]]
      : ['xdg-open', [url]];
  try {
    const child = run(command[0], command[1], { stdio: 'ignore', detached: true });
    child.on?.('error', () => {});
    child.unref?.();
    return true;
  } catch {
    return false;
  }
}

const HOST = '127.0.0.1';
const CALLBACK = '/auth/google/callback';

/**
 * Run a Desktop OAuth connect flow via either:
 * - `--callback-url <url>`: complete a previously started pending flow
 * - `--loopback`: bind an ephemeral 127.0.0.1 callback server, open browser, complete
 * - default (no flags): return `{ status: 'pending', url, redirect_uri, scopes }`
 */
export async function connectGoogleCli(google, { callbackUrl, loopback, account, scopes } = {}, {
  announce, open = openInBrowser, timeoutMs = 8 * 60 * 1000,
} = {}) {
  if (callbackUrl && loopback) throw new Error('Choose either --callback-url or --loopback');
  if (callbackUrl) {
    if (account) throw new Error('--account is only used when starting consent');
    return { status: 'connected', ...(await google.completeCli(callbackUrl)) };
  }
  if (!loopback) {
    return { status: 'pending', ...google.beginCli({ loginHint: account, scopes }) };
  }

  let handleCallback;
  const server = createServer((req, res) => handleCallback(req, res));
  server.listen(0, HOST);
  let timer;
  try {
    await once(server, 'listening');
    const authority = `${HOST}:${server.address().port}`;
    const base = `http://${authority}`;
    const consent = google.beginCli({ redirectUri: base + CALLBACK, loginHint: account, scopes, loopback: true });
    const expectedState = new URL(consent.url).searchParams.get('state');
    let claimed = false;
    const completed = new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(new Error('Timed out waiting for the Google loopback callback')), timeoutMs);
      handleCallback = async (req, res) => {
        let url;
        try { url = new URL(req.url, base); } catch { /* handled below */ }
        const reply = (code, body) => {
          res.writeHead(code, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'Connection': 'close' });
          res.end(body);
        };
        if (req.method !== 'GET' || req.headers.host !== authority || url?.origin !== base || url.pathname !== CALLBACK) {
          reply(404, 'Google OAuth callback endpoint');
          return;
        }
        if (claimed || url.searchParams.getAll('state').length !== 1 || url.searchParams.get('state') !== expectedState ||
            !(url.searchParams.has('code') || url.searchParams.has('error'))) {
          reply(400, 'Invalid or already used OAuth callback');
          return;
        }
        claimed = true;
        clearTimeout(timer);
        try {
          const result = await google.completeCli(url.href);
          reply(200, 'Google account connected through Present Auth. You can close this tab.');
          resolve({ status: 'connected', ...result });
        } catch (error) {
          reply(400, `Google account connection failed: ${error.message}`);
          reject(error);
        }
      };
      server.once('error', reject);
    });
    announce?.(consent.url);
    open?.(consent.url);
    return await completed;
  } finally {
    clearTimeout(timer);
    server.close();
  }
}
