import { randomBytes } from 'node:crypto';
import { type IncomingMessage, type Server, createServer } from 'node:http';
import AxeBuilder from '@axe-core/playwright';
import { type Page, test as base, expect } from '@playwright/test';
import { DATABASE, MAIL, NETWORK, TEMPLATE, docker, dsn } from './docker.ts';
import { CLIENT, type Provider, startProvider } from './provider.ts';

export { expect };

export const DISCLAIMER_ID = 'Konsep/demo — bukan produk resmi MRT Jakarta; data disimulasikan.';
export const DISCLAIMER_EN = 'Concept/demo — not an official MRT Jakarta product; data simulated.';

export interface Stack {
  /** The service under test. */
  auth: string;
  /** A small app on another port that plays the dashboard. */
  app: string;
  /** The name of its container. */
  container: string;
  /** The names of the cookies that came with each page load of the app. */
  seen: string[][];
  /** Plays Google. */
  google: Provider;
  /** One statement on the database of this test. */
  sql(statement: string): string;
}

const cookieNames = (request: IncomingMessage): string[] =>
  (request.headers.cookie ?? '').split('; ').filter(Boolean).map((pair) => pair.split('=')[0] ?? '');

function startApp(port: number, auth: string, seen: string[][]): Promise<Server> {
  const html = `<!doctype html><html lang="en"><title>App</title><h1>App</h1>
    <a href="${auth}/sign-in?return_to=${encodeURIComponent(`http://localhost:${port}/view?a=1&b=2#part`)}">Sign in</a>
    <form method="post" action="${auth}/v1/session/sign-out">
      <input type="hidden" name="return_to" value="http://localhost:${port}/view"><button>Sign out</button>
    </form></html>`;
  const server = createServer((request, response) => {
    if (request.url?.startsWith('/view')) seen.push(cookieNames(request));
    response.setHeader('content-type', 'text/html');
    response.setHeader('content-security-policy', `form-action 'self' ${auth}`);
    response.end(html);
  });
  return new Promise((resolve) => server.listen(port, () => resolve(server)));
}

/** Every test has its own service, app and copy of the database, so the tests can run at the same time. */
export const test = base.extend<{ stack: Stack }>({
  stack: [
    async ({}, use, info) => {
      const port = 4400 + info.parallelIndex;
      const auth = `http://localhost:${port}`;
      const app = `http://localhost:${port + 40}`;
      const database = `test_${info.parallelIndex}`;
      const name = `auth-e2e-${info.parallelIndex}`;
      const psql = (db: string, statement: string): string =>
        docker(['exec', DATABASE, 'psql', '-h', 'localhost', '-U', 'mrt3d', '-d', db, '-Atc', statement]);
      const remove = (): void => {
        docker(['rm', '-f', name]);
        psql('postgres', `DROP DATABASE IF EXISTS ${database} WITH (FORCE)`);
      };

      remove();
      psql('postgres', `CREATE DATABASE ${database} TEMPLATE ${TEMPLATE} STRATEGY FILE_COPY`);
      const google = await startProvider(port + 60);
      const env = [
        `AUTH_POSTGRES_DSN=${dsn(database)}`,
        `AUTH_PUBLIC_ORIGIN=${auth}`,
        `AUTH_ALLOWED_ORIGINS=${app}`,
        `AUTH_ADMIN_URL=${app}/admin`,
        `AUTH_HOME_URL=${app}/`,
        `AUTH_LANDING_URL=${app}/landing`,
        'AUTH_DEV_MODE=true',
        `AUTH_SMTP_URL=smtp://${MAIL}:1025`,
        `AUTH_GOOGLE_ISSUER=${google.issuer}`,
        `AUTH_GOOGLE_CLIENT_ID=${CLIENT}`,
        `AUTH_GOOGLE_CLIENT_KEY=${google.key}`,
      ].flatMap((variable) => ['-e', variable]);
      // Inside the container the name is this machine, as it is in the browser.
      const reach = ['-p', `127.0.0.1:${port}:8083`, '--add-host', `${google.host}:host-gateway`];
      docker(['run', '-d', '--name', name, '--label', NETWORK, '--network', NETWORK, ...reach, ...env, 'auth']);
      // Docker may accept a connection before the service listens, and then never answer it.
      const ready = (): Promise<number> =>
        fetch(`${auth}/readyz`, { signal: AbortSignal.timeout(1000) }).then((r) => r.status, () => 0);
      await expect.poll(ready, { timeout: 15_000 }).toBe(200);
      const seen: string[][] = [];
      const server = await startApp(port + 40, auth, seen);

      await use({
        auth,
        app,
        container: name,
        seen,
        google,
        sql: (statement) => psql(database, statement),
      });
      for (const one of [server, google.server]) {
        one.close();
        one.closeAllConnections();
      }
      remove();
    },
    // Docker can take long on a busy machine, which is no fault of the test.
    { timeout: 60_000 },
  ],
  baseURL: async ({ stack }, use) => use(stack.auth),
});

/** An open link, as a call of the admin makes it. Returns its path. */
export function newLink(stack: Stack, kind: 'invitations' | 'setup', login: string): string {
  const code = randomBytes(32).toString('hex');
  const hash = `sha256('${code}')`;
  const end = "now() + interval '72 hours'";
  stack.sql(
    kind === 'setup'
      ? `INSERT INTO auth.setup_links (code_hash, user_id, expires_at)
         SELECT ${hash}, id, ${end} FROM auth.users WHERE login = '${login}'`
      : `WITH i AS (INSERT INTO auth.invitations (code_hash, email, login, expires_at)
                    VALUES (${hash}, '${login}@example.org', '${login}', ${end}) RETURNING id)
         INSERT INTO auth.invitation_roles SELECT id, 'operator' FROM i`,
  );
  return `/${kind}/${code}`;
}

/** The claims of a token, not verified. */
export const decodeJwt = (token: string): { perms: string[] } =>
  JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString()) as { perms: string[] };

/** The cookie of the choices that all apps share. */
export const shared = async (page: Page): Promise<string | undefined> =>
  (await page.context().cookies()).find((cookie) => cookie.name === 'mrt3d_prefs')?.value;
export const share = (page: Page, stack: Stack, value: string): Promise<void> =>
  page.context().addCookies([{ name: 'mrt3d_prefs', value, url: stack.auth }]);

/** With high contrast every text needs 7:1; the rest is as without it. */
export async function noSeriousProblem(page: Page, name: string): Promise<void> {
  // A menu that fades in has too little contrast for a moment.
  await page.evaluate(() => Promise.all(document.getAnimations().map((animation) => animation.finished)));
  const axe = new AxeBuilder({ page });
  if (await page.locator('html').getAttribute('data-contrast')) axe.withRules(['color-contrast-enhanced']);
  const { violations } = await axe.analyze();
  const serious = violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  const found = serious.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`);
  expect(found, name).toEqual([]);
}

/** The same new credentials in both fields of a form. */
export async function fillNew(page: Page, password: string): Promise<void> {
  await page.locator('#password').fill(password);
  await page.locator('#again').fill(password);
  await page.keyboard.press('Enter');
}

export async function fillSignIn(page: Page, login: string, password = process.env['AUTH_E2E_INPUT'] ?? ''): Promise<void> {
  await page.locator('#login').fill(login);
  await page.locator('#password').fill(password);
  await page.keyboard.press('Enter');
}
