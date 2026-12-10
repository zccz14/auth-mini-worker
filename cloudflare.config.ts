import { bindings, defineConfig } from 'cf/config';
import entrypoint from './src/index.ts' with { type: 'cf-worker' };

export default defineConfig(({ mode }) => {
  const isDemo = mode === 'demo';

  return {
    worker: {
      name: isDemo ? 'auth-mini-worker-demo' : 'auth-mini-worker',
      entrypoint,
      // Keep this pinned: auth-mini-rs must stay on a compatibility_date that
      // reproduces the runtime semantics our contract tests were written against.
      compatibilityDate: '2026-10-25',
      observability: { enabled: true },
      // The GUI is served from the same origin as the API, because WebAuthn's rp_id is this host:
      // no other hostname can run the passkey ceremony for auth.ntnl.io.
      assets: {
        // Every request goes through src/index.ts, which serves /web/* itself, so unknown API paths
        // still answer JSON 404 instead of the SPA shell.
        runWorkerFirst: true,
        notFoundHandling: 'none',
      },
      env: {
        ASSETS: bindings.assets(),
        // auth-demo is a throwaway twin of production: same code, its own D1 (`auth-mini-demo`)
        // and its own hostname, so poking at it can never write to the database that production
        // will inherit. Its rp_id is auth-demo.ntnl.io, so passkeys registered for auth.ntnl.io
        // cannot authenticate here. That is expected, not a bug.
        DB: isDemo
          ? bindings.d1({
              name: 'auth-mini-demo',
              id: '17905ac0-3d1a-420d-a501-228a071f1e59',
            })
          : bindings.d1({
              name: 'auth-mini',
              id: '86c6dcd6-4c00-413e-b695-aec3b4cb9b98',
            }),
      },
      ...(isDemo ? { domains: ['auth-demo.ntnl.io'] } : {}),
    },
  };
});
