import test from 'node:test';
import assert from 'node:assert/strict';
import {
  KubeletAgent,
  buildTaskOutputScope,
  buildTaskReadScope,
  buildTaskStorageScopes,
} from '../web/kernel/kubelet-agent.js';

test('WEB-R3-P2-01: browser kubelet splits read-only input/image scope from output-only push scope matching os-native', () => {
  const spec = {
    workload_id: 'wl-1',
    image_ref: 'oci:team/base-image:v1',
    input_snapshot_ref: 'oci:team/inputs-a@sha256:' + 'a'.repeat(64),
    extra_inputs: {
      vol_in: 'cowfs:vol-readonly-1@snap1',
      oci_in: 'oci:team/inputs-b:latest',
    },
    output_repo: 'team/outputs',
  };

  const read = buildTaskReadScope(spec);
  assert.equal(read.registry_pull, true);
  assert.equal(read.registry_push, false, 'read scope must NEVER grant registry_push');
  assert.deepEqual(read.registry_repos, ['team/base-image', 'team/inputs-a', 'team/inputs-b']);
  assert.equal(read.volumes, true);
  assert.equal(read.volumes_ro, true);
  assert.deepEqual(read.volume_ids, ['vol-readonly-1']);
  assert.equal(read.cloud_fs, false);

  const output = buildTaskOutputScope(spec);
  assert.equal(output.registry_pull, true);
  assert.equal(output.registry_push, true);
  assert.deepEqual(output.registry_repos, ['team/outputs']);
  assert.equal(output.volumes, false);
  assert.deepEqual(output.volume_ids, []);
  assert.equal(output.cloud_fs, false);

  const both = buildTaskStorageScopes(spec);
  assert.deepEqual(both, { read, output });

  // No cowfs inputs -> volumes: false on read scope too.
  const noVolRead = buildTaskReadScope({
    workload_id: 'wl-2',
    image_ref: 'oci:team/base-image:v1',
    input_snapshot_ref: null,
    extra_inputs: {},
    output_repo: 'team/outputs',
  });
  assert.equal(noVolRead.volumes, false);
  assert.deepEqual(noVolRead.volume_ids, []);
  assert.equal(noVolRead.registry_push, false);
  assert.deepEqual(noVolRead.registry_repos, ['team/base-image']);
});

test('WEB-R3-P2-01: _executeClaimed derives separate read & output tokens, uses read token during boot/run and output token only for staging/promotion, and revokes both in finally', async () => {
  const derivedRequests = [];
  const revokedTokens = [];
  const ociTokenExchanges = [];
  let tokenCounter = 0;

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    if (u.pathname === '/api/service-auth') {
      const body = JSON.parse(init.body);
      if (body.derive_service_cred) {
        derivedRequests.push(body.derive_service_cred);
        const tok = `tok-${++tokenCounter}-${body.derive_service_cred.scope.registry_push ? 'out' : 'ro'}`;
        return new Response(JSON.stringify({ cred: { token: tok } }), { status: 200 });
      }
      if (body.revoke_tokens) {
        revokedTokens.push(...body.revoke_tokens.tokens);
        return new Response(JSON.stringify({ revoked: body.revoke_tokens.tokens.length }), { status: 200 });
      }
    }
    if (u.pathname === '/v2/token') {
      ociTokenExchanges.push({
        scope: u.searchParams.get('scope') || '',
        token: init.headers?.['X-Process-Token'] || init.headers?.['x-process-token'],
      });
      return new Response(JSON.stringify({ token: 'bearer-ok' }), { status: 200 });
    }
    if (u.pathname.startsWith('/v2/team/outputs/manifests/')) {
      if (init.method === 'GET' && !init.headers?.Authorization) {
        return new Response('', {
          status: 401,
          headers: {
            'www-authenticate': 'Bearer realm="/v2/token",service="os-registry",scope="repository:team/outputs:pull"',
          },
        });
      }
      if (init.method === 'GET') {
        return new Response(new Uint8Array([1, 2, 3]), {
          status: 200,
          headers: { 'content-type': 'application/vnd.oci.image.manifest.v1+json' },
        });
      }
      return new Response('', { status: 201 });
    }
    if (u.pathname === '/api/cluster/rpc') {
      return new Response(JSON.stringify({ succeeded: true, revision: 9 }), { status: 200 });
    }
    return new Response('not found', { status: 404 });
  };

  let bootCfgSeen = null;
  let capturedOciFetch = null;
  const FakeSandboxKernel = {
    async boot(cfgJson, ociFetch) {
      bootCfgSeen = JSON.parse(cfgJson);
      capturedOciFetch = ociFetch;
      // Simulate pull token exchange during boot (must use read-only token!).
      await ociFetch('GET', '/v2/token?scope=repository:team/base:pull', { 'X-Process-Token': bootCfgSeen.storage_token }, new Uint8Array());
      return {
        executable_bytes: () => new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]),
        memory_max_bytes: () => 16 * 1024 * 1024,
        argv_json: () => JSON.stringify(['/app']),
        env_json: () => JSON.stringify([]),
        read_summary: async () => 'ok',
        stage_output: async (repo, stagingTag) => {
          // Simulate push token exchange inside Rust `stage_output` (even though Rust struct still
          // holds `bootCfgSeen.storage_token`, `defaultOciFetch` MUST inject `outputToken`!).
          await capturedOciFetch('GET', `/v2/token?scope=repository:${repo}:pull,push`, { 'X-Process-Token': bootCfgSeen.storage_token }, new Uint8Array());
          return JSON.stringify({
            repo,
            staging_tag: stagingTag,
            manifest_digest: 'sha256:' + 'b'.repeat(64),
            media_type: 'application/vnd.oci.image.manifest.v1+json',
            output_ref: `oci:${repo}@sha256:${'b'.repeat(64)}`,
          });
        },
        close: async () => {},
        free: () => {},
      };
    },
  };

  const agent = new KubeletAgent({
    baseUrl: 'https://cluster.test',
    fetchImpl,
    storage: { load: async () => null, save: async () => {}, clear: async () => {} },
    getSandboxKernel: () => FakeSandboxKernel,
    createSandboxWorker: async () => {
      const listeners = new Map();
      return {
        on(ev, fn) { listeners.set(ev, fn); },
        postMessage() {
          queueMicrotask(() => listeners.get('message')?.({ type: 'exit', code: 0 }));
        },
        terminate: async () => {},
      };
    },
  });
  agent.enrollment = {
    node_id: 'node-1',
    cluster: 'c1',
    tenant: 't1',
    enrollment_id: 'en-1',
    instance_id: 'inst-1',
    host_proof: 'p'.repeat(64),
    token: 'parent-token',
  };
  agent.leaseId = 1;
  agent.selfFenceDeadlineMs = Date.now() + 60_000;
  agent.nodeModRevision = 5;

  const spec = {
    workload_id: 'wl-split',
    image_ref: 'oci:team/base:v1',
    entrypoint: '/app',
    args: [],
    env: {},
    input_snapshot_ref: 'oci:team/input-data:v1',
    extra_inputs: {},
    output_repo: 'team/outputs',
    timeout_secs: 60,
    memory_max_bytes: 16 * 1024 * 1024,
    pids_max: 4,
  };
  const claimed = {
    workload: { workload_id: 'wl-split', desired_state: 'running', current_attempt: 1 },
    workloadModRev: 4,
    attempt: { workload_id: 'wl-split', attempt_generation: 1, node_generation: 1, node_id: 'node-1' },
    attemptModRev: 4,
  };

  await agent._executeClaimed(spec, claimed);

  assert.equal(derivedRequests.length, 2, 'must derive separate read and output tokens');
  assert.equal(derivedRequests[0].scope.registry_push, false);
  assert.deepEqual(derivedRequests[0].scope.registry_repos, ['team/base', 'team/input-data']);
  assert.equal(derivedRequests[1].scope.registry_push, true);
  assert.equal(derivedRequests[1].scope.volumes, false);
  assert.deepEqual(derivedRequests[1].scope.registry_repos, ['team/outputs']);
  assert.equal(bootCfgSeen.storage_token, 'tok-1-ro', 'SandboxKernel.boot must receive only the read-only token');
  assert.equal(bootCfgSeen.allow_unsigned_dev, false, 'unconfigured kubelet agent must fail closed');
  assert.equal('trust_json' in bootCfgSeen, false);
  assert.deepEqual(ociTokenExchanges, [
    { scope: 'repository:team/base:pull', token: 'tok-1-ro' },
    { scope: 'repository:team/outputs:pull,push', token: 'tok-2-out' },
    { scope: 'repository:team/outputs:pull', token: 'tok-2-out' },
  ]);
  assert.deepEqual(revokedTokens.sort(), ['tok-1-ro', 'tok-2-out']);
});

test('WEB-R3-P2-01: _deriveStorageTokens revokes readToken immediately if outputToken derivation fails', async () => {
  const revoked = [];
  let calls = 0;
  const agent = new KubeletAgent({
    baseUrl: 'https://cluster.test',
    fetchImpl: async (url, init = {}) => {
      const body = JSON.parse(init.body);
      if (body.derive_service_cred) {
        calls++;
        if (calls === 1) return new Response(JSON.stringify({ cred: { token: 'tok-ro-leak-check' } }), { status: 200 });
        return new Response(JSON.stringify({ error: 'output repo forbidden', errno: 'EACCES' }), { status: 403 });
      }
      if (body.revoke_tokens) {
        revoked.push(...body.revoke_tokens.tokens);
        return new Response(JSON.stringify({ revoked: body.revoke_tokens.tokens.length }), { status: 200 });
      }
      return new Response('', { status: 404 });
    },
    storage: { load: async () => null, save: async () => {}, clear: async () => {} },
  });
  agent.enrollment = {
    node_id: 'node-1',
    cluster: 'c1',
    tenant: 't1',
    enrollment_id: 'en-1',
    instance_id: 'inst-1',
    host_proof: 'p'.repeat(64),
    token: 'parent-token',
  };
  await assert.rejects(
    agent._deriveStorageTokens({
      workload_id: 'wl-fail',
      image_ref: 'oci:team/base:v1',
      input_snapshot_ref: null,
      extra_inputs: {},
      output_repo: 'team/forbidden-out',
      timeout_secs: 60,
    }),
    /output repo forbidden/,
  );
  assert.deepEqual(revoked, ['tok-ro-leak-check']);
});

test('kubelet host control wire status matches strict abi::kubelet_ctl::KubeletStatus schema', async () => {
  const agent = new KubeletAgent({
    baseUrl: 'https://cluster.test',
    fetchImpl: async () => new Response('', { status: 404 }),
    storage: { load: async () => null, save: async () => {}, clear: async () => {} },
  });
  // Populate JS-only diagnostic fields to ensure they are excluded from `/run/kubelet/host.sock` wire replies.
  agent.unschedulableReasons.set('wl-big', 'memory exceeds node limit');

  const expectedStatusKeys = [
    'active_attempts',
    'cluster',
    'completed_attempts',
    'enrolled',
    'enrollment_id',
    'instance_id',
    'last_error',
    'node_generation',
    'node_id',
    'running',
    'state',
    'tenant',
  ];

  const hello = JSON.parse(await agent.handleHostControlRequest(JSON.stringify({ op: 'hello', versions: [1] })));
  assert.deepEqual(hello, { kind: 'welcome', version: 1, host_kind: 'browser' });

  for (const [op, expectedKind] of [['status', 'status'], ['drain', 'draining'], ['stop', 'stopped']]) {
    const reply = JSON.parse(await agent.handleHostControlRequest(JSON.stringify({ op })));
    assert.equal(reply.kind, expectedKind);
    assert.deepEqual(Object.keys(reply.status).sort(), expectedStatusKeys);
    assert.equal('node_limits' in reply.status, false);
    assert.equal('unschedulable' in reply.status, false);
  }
  // JS-side diagnostic snapshot still preserves node_limits and unschedulable.
  assert.equal(agent.status().unschedulable['wl-big'], 'memory exceeds node limit');
  assert.ok(agent.status().node_limits);
});

test('H3: KubeletAgent forwards trust_json with allow_unsigned_dev=false and only sets allow_unsigned_dev when unanchored', async () => {
  const seen = [];
  let policy = { trustJson: '{"version":3}', allowUnsignedDev: true };
  const agent = new KubeletAgent({
    baseUrl: 'https://cluster.test',
    fetchImpl: async (url, init = {}) => {
      const u = new URL(url);
      if (u.pathname === '/api/service-auth') {
        const body = JSON.parse(init.body);
        if (body.derive_service_cred) {
          return new Response(JSON.stringify({ cred: { token: 'tok' } }), { status: 200 });
        }
        return new Response(JSON.stringify({ revoked: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ succeeded: true, revision: 9 }), { status: 200 });
    },
    storage: { load: async () => null, save: async () => {}, clear: async () => {} },
    getTrustPolicy: () => policy,
    getSandboxKernel: () => ({
      async boot(cfgJson) {
        seen.push(JSON.parse(cfgJson));
        throw Object.assign(new Error('stop-after-capture'), { errno: 'EACCES' });
      },
    }),
  });
  agent.enrollment = {
    node_id: 'node-1', cluster: 'c1', tenant: 't1', enrollment_id: 'en-1',
    instance_id: 'inst-1', host_proof: 'p'.repeat(64), token: 'parent-token',
  };
  agent.leaseId = 1;
  agent.selfFenceDeadlineMs = Date.now() + 60_000;
  agent.nodeModRevision = 5;
  const spec = {
    workload_id: 'wl-trust', image_ref: 'oci:team/base:v1', entrypoint: '/app',
    args: [], env: {}, input_snapshot_ref: null, extra_inputs: {}, output_repo: 'team/out',
    timeout_secs: 60, memory_max_bytes: 16 * 1024 * 1024, pids_max: 4,
  };
  const claimed = {
    workload: { workload_id: 'wl-trust', desired_state: 'running', current_attempt: 1 },
    workloadModRev: 4,
    attempt: { workload_id: 'wl-trust', attempt_generation: 1, node_generation: 1, node_id: 'node-1' },
    attemptModRev: 4,
  };

  // 1. Anchored trust_json ALWAYS forces allow_unsigned_dev: false even if allowUnsignedDev was true.
  await agent._executeClaimed(spec, claimed);
  assert.equal(seen[0].trust_json, '{"version":3}');
  assert.equal(seen[0].allow_unsigned_dev, false);

  // 2. Unanchored dev loopback explicitly forwards allow_unsigned_dev: true without trust_json.
  policy = { trustJson: null, allowUnsignedDev: true };
  await agent._executeClaimed(spec, claimed);
  assert.equal('trust_json' in seen[1], false);
  assert.equal(seen[1].allow_unsigned_dev, true);

  // 3. Fail-closed after trust-sync clear.
  policy = { trustJson: null, allowUnsignedDev: false };
  await agent._executeClaimed(spec, claimed);
  assert.equal('trust_json' in seen[2], false);
  assert.equal(seen[2].allow_unsigned_dev, false);
});
