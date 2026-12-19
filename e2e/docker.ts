import { execFileSync } from 'node:child_process';

/** Names of this run only, so nothing else on the machine is touched. */
export const NETWORK = 'auth-e2e';
export const DATABASE = 'auth-e2e-db';
export const MAIL = 'auth-e2e-mail';
/** Where the tests read the messages. */
export const MAILPIT = 'http://localhost:4480';
/** The database that every test gets a copy of, with one account per role. */
export const TEMPLATE = 'template_auth';

export const dsn = (database: string): string => `postgres://mrt3d@${DATABASE}:5432/${database}?sslmode=disable`;

export function docker(args: readonly string[], input?: string): string {
  return execFileSync('docker', args, { encoding: 'utf8', input, stdio: ['pipe', 'pipe', 'pipe'] }).trim();
}

/** Every container of a run carries the name of the network as a label. */
export function cleanUp(): void {
  const ids = docker(['ps', '-aq', '--filter', `label=${NETWORK}`]).split('\n').filter(Boolean);
  if (ids.length > 0) docker(['rm', '-f', '-v', ...ids]);
  if (docker(['network', 'ls', '-q', '--filter', `name=^${NETWORK}$`])) docker(['network', 'rm', NETWORK]);
}
