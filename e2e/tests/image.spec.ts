import { decodeJwt, expect, test } from '../auth.ts';
import { docker } from '../docker.ts';

/** What `make up` and then `make demo-reset` of platform do, with no setting at all. */
test('a key that the service made survives a restart and signs the tokens of the command line', async ({ stack }) => {
  const mint = (): string => docker(['exec', stack.container, '/auth', 'token', 'mint', '--login', 'operator']);
  const state = async (token: string): Promise<unknown> => {
    const response = await fetch(`${stack.auth}/v1/session`, { headers: { cookie: `mrt3d_access=${token}` } });
    return ((await response.json()) as { state: unknown }).state;
  };
  const keySet = (): Promise<unknown> => fetch(`${stack.auth}/.well-known/jwks.json`).then((r) => r.json());

  const token = mint();
  expect(decodeJwt(token).perms).toEqual(['sim.control']);
  expect(await state(token)).toBe('signed_in');
  const before = await keySet();
  docker(['restart', stack.container]);
  await expect.poll(() => keySet().catch(() => null), { timeout: 15_000 }).toEqual(before);
  expect(await state(token)).toBe('signed_in');
  expect(await state(mint())).toBe('signed_in');
  const file = docker(['exec', stack.container, 'stat', '-c', '%a %U', '/var/lib/auth/signing-key']);
  expect(file).toBe('600 auth');
});
