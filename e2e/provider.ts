import { createHash, createSign, generateKeyPairSync, randomBytes } from 'node:crypto';
import { type IncomingMessage, type Server, createServer } from 'node:http';

export const CLIENT = 'mrt3d.apps.example.org';

export interface Provider {
  server: Server;
  /** A name that browsers take for this machine, and another site than the service. */
  host: string;
  issuer: string;
  /** The client key, made up for one test. */
  key: string;
  /** Who sits in front of the page of the provider. */
  person: { sub: string; email: string };
}

const body = async (request: IncomingMessage): Promise<URLSearchParams> => {
  let text = '';
  for await (const part of request) text += String(part);
  return new URLSearchParams(text);
};

/** An OpenID provider with one page: go on, or cancel. `tests/google.rs` has the one that answers wrongly. */
export async function startProvider(port: number): Promise<Provider> {
  const host = 'google.localhost';
  const issuer = `http://${host}:${port}`;
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'one', alg: 'RS256', use: 'sig' };
  const part = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url');
  const codes = new Map<string, URLSearchParams>();

  const token = (asked: URLSearchParams): string => {
    const now = Math.floor(Date.now() / 1000);
    const claims = { iss: issuer, aud: CLIENT, azp: CLIENT, iat: now, exp: now + 3600, nonce: asked.get('nonce') };
    const text = `${part({ alg: 'RS256', kid: 'one' })}.${part({ ...claims, ...provider.person, email_verified: true })}`;
    return `${text}.${createSign('RSA-SHA256').update(text).sign(privateKey, 'base64url')}`;
  };

  const server = createServer(async (request, response) => {
    const url = new URL(request.url ?? '/', issuer);
    const json = (value: object, status = 200): void => {
      response.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value));
    };
    const asked = url.searchParams;
    const goBack = (name: string, value: string): void => {
      const to = new URL(asked.get('redirect_uri') ?? '');
      to.searchParams.set('state', asked.get('state') ?? '');
      to.searchParams.set(name, value);
      response.writeHead(302, { location: to.href }).end();
    };
    switch (url.pathname) {
      case '/.well-known/openid-configuration':
        return json({
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/token`,
          jwks_uri: `${issuer}/keys`,
        });
      case '/keys':
        return json({ keys: [jwk] });
      case '/authorize':
        response.setHeader('content-type', 'text/html');
        return void response.end(`<!doctype html><html lang="en"><title>Provider</title><h1>Provider</h1>
          <a href="/yes${url.search.replaceAll('&', '&amp;')}">Continue</a>
          <a href="/no${url.search.replaceAll('&', '&amp;')}">Cancel</a></html>`);
      case '/no':
        return goBack('error', 'access_denied');
      case '/yes': {
        const code = randomBytes(16).toString('hex');
        codes.set(code, asked);
        return goBack('code', code);
      }
      case '/token': {
        const sent = await body(request);
        const given = codes.get(sent.get('code') ?? '');
        codes.delete(sent.get('code') ?? '');
        const challenge = createHash('sha256').update(sent.get('code_verifier') ?? '').digest('base64url');
        const good =
          given !== undefined &&
          given.get('code_challenge') === challenge &&
          given.get('redirect_uri') === sent.get('redirect_uri') &&
          sent.get('client_id') === CLIENT &&
          sent.get('client_secret') === provider.key;
        return good ? json({ id_token: token(given) }) : json({ error: 'invalid_grant' }, 400);
      }
      default:
        return json({}, 404);
    }
  });
  const key = randomBytes(24).toString('hex');
  const provider = { server, host, issuer, key, person: { sub: 'nobody', email: 'nobody@example.org' } };
  await new Promise<void>((resolve) => server.listen(port, resolve));
  return provider;
}
