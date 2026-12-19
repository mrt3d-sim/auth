import { randomBytes } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { DATABASE, MAIL, NETWORK, TEMPLATE, cleanUp, docker, dsn } from './docker.ts';

/** A mail server, and PostgreSQL filled by the command line of the image `auth`. The password exists only while the tests run. */
export default async function setup(): Promise<() => void> {
  cleanUp();
  docker(['network', 'create', NETWORK]);
  const trust = ['-e', 'POSTGRES_HOST_AUTH_METHOD=trust', '-e', 'POSTGRES_USER=mrt3d'];
  docker(['run', '-d', '--name', DATABASE, '--label', NETWORK, '--network', NETWORK, ...trust, 'postgres:18.1-alpine']);
  const mail = ['--name', MAIL, '--label', NETWORK, '--network', NETWORK, '-p', '127.0.0.1:4480:8025'];
  docker(['run', '-d', ...mail, 'axllent/mailpit:v1.35.1']);
  for (let tries = 0; ; tries++) {
    try {
      // Over TCP: during its first start, PostgreSQL only listens on the socket.
      docker(['exec', DATABASE, 'psql', '-h', 'localhost', '-U', 'mrt3d', '-c', `CREATE DATABASE ${TEMPLATE}`]);
      break;
    } catch (error) {
      if (tries === 60) throw error;
      await sleep(500);
    }
  }
  const password = randomBytes(24).toString('base64url');
  process.env['AUTH_E2E_INPUT'] = password;
  for (const role of ['owner', 'operator']) {
    const env = ['-e', `AUTH_POSTGRES_DSN=${dsn(TEMPLATE)}`];
    const command = ['user', 'create', '--login', role, '--role', role];
    docker(['run', '-i', '--rm', '--network', NETWORK, ...env, 'auth', ...command], password);
  }
  return cleanUp;
}
