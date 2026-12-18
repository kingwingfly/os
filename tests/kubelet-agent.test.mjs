import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  KubeletAgent,
  buildTaskOutputScope,
  buildTaskReadScope,
  buildTaskStorageScopes,
  parseTaskSpec,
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
    allow_public_output: true,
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
    allow_public_output: true,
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

function makeCustodyTestHarness({ trustPolicy = { trustJson: '{"version":3}', allowUnsignedDev: false }, provisionOutputCustody = undefined, stageKeyCustody = undefined } = {}) {
  const txns = [];
  const derivedScopes = [];
  const revokedTokens = [];
  const bootCfgs = [];
  let stageCalls = 0;
  let tokSeq = 0;

  const decodeB64Json = b64 => JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    if (u.pathname === '/api/service-auth') {
      const body = JSON.parse(init.body);
      if (body.derive_service_cred) {
        derivedScopes.push(body.derive_service_cred.scope);
        return new Response(JSON.stringify({ cred: { token: `tok-${++tokSeq}` } }), { status: 200 });
      }
      if (body.revoke_tokens) {
        revokedTokens.push(...body.revoke_tokens.tokens);
        return new Response(JSON.stringify({ revoked: body.revoke_tokens.tokens.length }), { status: 200 });
      }
    }
    if (u.pathname === '/api/cluster/rpc') {
      const rpc = JSON.parse(init.body);
      txns.push(rpc);
      return new Response(JSON.stringify({ succeeded: true, revision: 11 }), { status: 200 });
    }
    if (u.pathname.startsWith('/v2/')) {
      if (init.method === 'GET') {
        return new Response(new Uint8Array([1, 2, 3]), {
          status: 200,
          headers: { 'content-type': 'application/vnd.oci.image.manifest.v1+json' },
        });
      }
      return new Response('', { status: 201 });
    }
    return new Response('not found', { status: 404 });
  };

  const agent = new KubeletAgent({
    baseUrl: 'https://cluster.test',
    fetchImpl,
    storage: { load: async () => null, save: async () => {}, clear: async () => {} },
    getTrustPolicy: () => trustPolicy,
    provisionOutputCustody,
    getSandboxKernel: () => ({
      async boot(cfgJson) {
        bootCfgs.push(JSON.parse(cfgJson));
        return {
          executable_bytes: () => new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]),
          memory_max_bytes: () => 16 * 1024 * 1024,
          argv_json: () => JSON.stringify(['/app']),
          env_json: () => JSON.stringify([]),
          read_summary: async () => 'done',
          stage_output: async (repo, stagingTag) => {
            stageCalls += 1;
            return JSON.stringify({
              repo,
              staging_tag: stagingTag,
              manifest_digest: 'sha256:' + 'c'.repeat(64),
              media_type: 'application/vnd.oci.image.manifest.v1+json',
              output_ref: `oci:${repo}@sha256:${'c'.repeat(64)}`,
              ...(stageKeyCustody ? { key_custody: stageKeyCustody } : {}),
            });
          },
          close: async () => {},
          free: () => {},
        };
      },
    }),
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
    node_id: 'node-1', cluster: 'c1', tenant: 't1', enrollment_id: 'en-1',
    instance_id: 'inst-1', host_proof: 'p'.repeat(64), token: 'parent-token',
  };
  agent.leaseId = 1;
  agent.selfFenceDeadlineMs = Date.now() + 60_000;
  agent.nodeModRevision = 5;

  const claimedFor = wid => ({
    workload: { workload_id: wid, desired_state: 'running', current_attempt: 1 },
    workloadModRev: 4,
    attempt: { workload_id: wid, attempt_generation: 2, node_generation: 3, node_id: 'node-1' },
    attemptModRev: 4,
  });

  const lastPublishedPuts = () => {
    const rpc = txns[txns.length - 1];
    const txn = rpc?.call ?? rpc;
    assert.ok(txn && txn.op === 'txn', 'expected result publish txn');
    return Object.fromEntries(txn.success.map(op => [op.key, decodeB64Json(op.value_b64)]));
  };

  return {
    agent,
    bootCfgs,
    derivedScopes,
    revokedTokens,
    txns,
    claimedFor,
    lastPublishedPuts,
    getStageCalls: () => stageCalls,
  };
}

test('Wave E Round-4 (New High 3): signed read-only job (no output_repo) sets allow_public_output=true and skips output staging', async () => {
  const h = makeCustodyTestHarness();
  const spec = {
    workload_id: 'wl-ro',
    image_ref: 'oci:team/base:v1',
    entrypoint: '/app',
    args: [],
    env: {},
    input_snapshot_ref: 'oci:team/in:v1',
    extra_inputs: {},
    input_crypto: { origin_lineage_id: 'aa'.repeat(16), key_epoch: 1, dek_b64: 'A'.repeat(43) },
    timeout_secs: 60,
    memory_max_bytes: 16 * 1024 * 1024,
    pids_max: 4,
  };
  await h.agent._executeClaimed(spec, h.claimedFor('wl-ro'));

  assert.equal(h.derivedScopes.length, 1, 'read-only job derives only read token');
  assert.equal(h.derivedScopes[0].registry_push, false);
  assert.equal(h.bootCfgs.length, 1);
  assert.equal(h.bootCfgs[0].allow_unsigned_dev, false);
  assert.equal(h.bootCfgs[0].allow_public_output, true);
  assert.deepEqual(h.bootCfgs[0].input_crypto, spec.input_crypto);
  assert.equal(h.getStageCalls(), 0, 'read-only job must not call stage_output');
  const puts = h.lastPublishedPuts();
  assert.equal(puts['/t/t1/results/wl-ro'].exit_code, 0);
  assert.equal('output_ref' in puts['/t/t1/results/wl-ro'], false);
  assert.deepEqual(h.revokedTokens, ['tok-1']);
});

test('Wave E Round-4 (New High 3): signed job with allow_public_output=true (via spec or trustPolicy) boots and stages cleanly', async () => {
  for (const viaPolicy of [false, true]) {
    const h = makeCustodyTestHarness({
      trustPolicy: { trustJson: '{"version":3}', allowUnsignedDev: false, allowPublicOutput: viaPolicy },
    });
    const wid = viaPolicy ? 'wl-pub-policy' : 'wl-pub-spec';
    const spec = {
      workload_id: wid,
      image_ref: 'oci:team/base:v1',
      entrypoint: '/app',
      args: [],
      env: {},
      input_snapshot_ref: null,
      extra_inputs: {},
      output_repo: 'team/public-out',
      ...(!viaPolicy ? { allow_public_output: true } : {}),
      timeout_secs: 60,
      memory_max_bytes: 16 * 1024 * 1024,
      pids_max: 4,
    };
    await h.agent._executeClaimed(spec, h.claimedFor(wid));
    assert.equal(h.bootCfgs.length, 1);
    assert.equal(h.bootCfgs[0].allow_public_output, true);
    assert.equal(h.bootCfgs[0].allow_unsigned_dev, false);
    assert.equal(h.getStageCalls(), 1);
    const puts = h.lastPublishedPuts();
    assert.equal(puts[`/t/t1/results/${wid}`].exit_code, 0);
    assert.equal(puts[`/t/t1/results/${wid}/key_custody`], undefined);
    assert.deepEqual(h.revokedTokens.sort(), ['tok-1', 'tok-2']);
  }
});

test('Wave E Round-4 (New High 3): signed job invokes provisionOutputCustody, forwards crypto fields into bootCfg, and publishes key_custody atomically', async () => {
  const provisionedCalls = [];
  const fakeOutputCrypto = {
    origin_lineage_id: 'ab'.repeat(16),
    key_epoch: 1,
    dek_b64: 'B'.repeat(43),
    granter_vk_b64: 'C'.repeat(3456),
    custody_ref: 'vault://team/out/ep1',
  };
  const fakeEpochJson = JSON.stringify({ origin_lineage_id: 'ab'.repeat(16), new_key_epoch: 1, wraps: [], sealed_keyring: [] });
  const fakeKeyCustody = {
    origin_lineage_id: 'ab'.repeat(16),
    key_epoch: 1,
    dek_commit_b64: 'D'.repeat(64),
    wrap_count: 1,
    recipient_kids: ['1'.repeat(96)],
    granter_kids: ['2'.repeat(96)],
    initial_epoch_sha384: '3'.repeat(96),
  };
  const h = makeCustodyTestHarness({
    provisionOutputCustody: async ctx => {
      provisionedCalls.push(ctx);
      return { output_crypto: fakeOutputCrypto, output_initial_epoch_json: fakeEpochJson };
    },
    stageKeyCustody: fakeKeyCustody,
  });
  const spec = {
    workload_id: 'wl-enc',
    image_ref: 'oci:team/base:v1',
    entrypoint: '/app',
    args: [],
    env: {},
    input_snapshot_ref: null,
    extra_inputs: { aux: 'oci:team/aux:v1' },
    input_cryptos: { aux: { origin_lineage_id: 'ef'.repeat(16), key_epoch: 2, dek_b64: 'E'.repeat(43) } },
    output_repo: 'team/enc-out',
    timeout_secs: 60,
    memory_max_bytes: 16 * 1024 * 1024,
    pids_max: 4,
  };
  await h.agent._executeClaimed(spec, h.claimedFor('wl-enc'));

  assert.equal(provisionedCalls.length, 1);
  assert.equal(provisionedCalls[0].workloadId, 'wl-enc');
  assert.equal(provisionedCalls[0].attemptGeneration, 2);
  assert.equal(provisionedCalls[0].spec, spec);

  assert.equal(h.bootCfgs.length, 1);
  assert.equal(h.bootCfgs[0].allow_public_output, false);
  assert.deepEqual(h.bootCfgs[0].output_crypto, fakeOutputCrypto);
  assert.equal(h.bootCfgs[0].output_initial_epoch_json, fakeEpochJson);
  assert.deepEqual(h.bootCfgs[0].input_cryptos, spec.input_cryptos);
  assert.equal(h.getStageCalls(), 1);

  const puts = h.lastPublishedPuts();
  const resRec = puts['/t/t1/results/wl-enc'];
  assert.equal(resRec.exit_code, 0);
  // Keep strict ResultRecord schema untouched (`#[serde(deny_unknown_fields)]`) while publishing
  // key_custody atomically under `/t/<tenant>/results/<wid>/key_custody` in the same CAS txn!
  assert.equal('key_custody' in resRec, false);
  assert.deepEqual(puts['/t/t1/results/wl-enc/key_custody'], fakeKeyCustody);
  assert.deepEqual(h.revokedTokens.sort(), ['tok-1', 'tok-2']);
});

test('Wave E Round-4 (New High 3): signed job with output_repo missing custody fails cleanly with explicit diagnostic and revokes tokens', async () => {
  const h = makeCustodyTestHarness();
  const spec = {
    workload_id: 'wl-no-custody',
    image_ref: 'oci:team/base:v1',
    entrypoint: '/app',
    args: [],
    env: {},
    input_snapshot_ref: null,
    extra_inputs: {},
    output_repo: 'team/enc-out',
    timeout_secs: 60,
    memory_max_bytes: 16 * 1024 * 1024,
    pids_max: 4,
  };
  await h.agent._executeClaimed(spec, h.claimedFor('wl-no-custody'));

  assert.equal(h.bootCfgs.length, 0, 'must fail before booting SandboxKernel when custody is absent');
  assert.equal(h.getStageCalls(), 0);
  assert.equal(h.agent.completedAttempts, 1);
  const puts = h.lastPublishedPuts();
  const resRec = puts['/t/t1/results/wl-no-custody'];
  assert.equal(resRec.exit_code, 127);
  assert.match(resRec.summary, /output_crypto/);
  assert.match(resRec.summary, /allow_public_output/);
  assert.deepEqual(h.revokedTokens.sort(), ['tok-1', 'tok-2']);
});

test('Wave E Round-4b (#8a): parseTaskSpec preserves custody fields from os.task/* labels and top-level workload properties', () => {
  const inputCrypto = { origin_lineage_id: 'aa'.repeat(16), key_epoch: 1, dek_b64: 'A'.repeat(43) };
  const inputCryptos = { aux: { origin_lineage_id: 'bb'.repeat(16), key_epoch: 2, dek_b64: 'B'.repeat(43) } };
  const outputCrypto = { origin_lineage_id: 'cc'.repeat(16), key_epoch: 1, dek_b64: 'C'.repeat(43) };
  const epochJson = JSON.stringify({ origin_lineage_id: 'cc'.repeat(16), new_key_epoch: 1, wraps: [] });

  // From os.task/* labels:
  const fromLabels = parseTaskSpec({
    workload_id: 'wl-labels',
    image_ref: 'oci:team/base:v1',
    labels: {
      'os.task/sdk_version': '1',
      'os.task/entrypoint': '/app',
      'os.task/output_repo': 'team/out',
      'os.task/allow_public_output': 'true',
      'os.task/input_crypto_json': JSON.stringify(inputCrypto),
      'os.task/input_cryptos_json': JSON.stringify(inputCryptos),
      'os.task/output_crypto_json': JSON.stringify(outputCrypto),
      'os.task/output_initial_epoch_json': epochJson,
    },
  });
  assert.ok(fromLabels);
  assert.equal(fromLabels.allow_public_output, true);
  assert.deepEqual(fromLabels.input_crypto, inputCrypto);
  assert.deepEqual(fromLabels.input_cryptos, inputCryptos);
  assert.deepEqual(fromLabels.output_crypto, outputCrypto);
  assert.equal(fromLabels.output_initial_epoch_json, epochJson);

  // From top-level workload properties:
  const fromProps = parseTaskSpec({
    workload_id: 'wl-props',
    image_ref: 'oci:team/base:v1',
    allow_public_output: false,
    input_crypto: inputCrypto,
    input_cryptos: inputCryptos,
    output_crypto: outputCrypto,
    output_initial_epoch_json: epochJson,
    labels: {
      'os.task/sdk_version': '1',
      'os.task/entrypoint': '/app',
      'os.task/output_repo': 'team/out',
    },
  });
  assert.ok(fromProps);
  assert.equal(fromProps.allow_public_output, false);
  assert.deepEqual(fromProps.input_crypto, inputCrypto);
  assert.deepEqual(fromProps.input_cryptos, inputCryptos);
  assert.deepEqual(fromProps.output_crypto, outputCrypto);
  assert.equal(fromProps.output_initial_epoch_json, epochJson);

  // Absent custody fields stay omitted; malformed values return null.
  const plain = parseTaskSpec({
    workload_id: 'wl-plain',
    image_ref: 'oci:team/base:v1',
    labels: {
      'os.task/sdk_version': '1',
      'os.task/entrypoint': '/app',
      'os.task/output_repo': 'team/out',
    },
  });
  assert.ok(plain);
  assert.equal('allow_public_output' in plain, false);
  assert.equal('output_crypto' in plain, false);
  assert.equal(parseTaskSpec({
    workload_id: 'wl-bad',
    image_ref: 'oci:team/base:v1',
    labels: {
      'os.task/sdk_version': '1',
      'os.task/entrypoint': '/app',
      'os.task/output_repo': 'team/out',
      'os.task/allow_public_output': 'yes',
    },
  }), null);
  assert.equal(parseTaskSpec({
    workload_id: 'wl-bad-json',
    image_ref: 'oci:team/base:v1',
    labels: {
      'os.task/sdk_version': '1',
      'os.task/entrypoint': '/app',
      'os.task/output_repo': 'team/out',
      'os.task/output_crypto_json': '[1,2,3]',
    },
  }), null);
});

test('Wave E Round-4b (#8b): _publishResult chunks >200 KiB key_custody across .../key_custody/0..N under cluster-state value and txn limits', async () => {
  const MAX_VALUE = 256 * 1024;
  const MAX_TXN_WRITE = 512 * 1024;
  const makeBigCustody = count => ({
    dek_commit_b64: 'K'.repeat(64),
    wrap_count: count,
    initial_epoch_sha384: 'a'.repeat(96),
    custody_ref: `ref-${count}`,
    initial_epoch: {
      origin_lineage_id: 'cd'.repeat(16),
      new_key_epoch: 1,
      wraps: Array.from({ length: count }, (_, i) => ({
        recipient_kid_hex: i.toString(16).padStart(96, '0'),
        wrap_json: 'W'.repeat(9000),
      })),
    },
  });

  // Case 1: 32 recipients (~295 KiB > 256 KiB single value, <= 400 KiB single CAS txn).
  const big32 = makeBigCustody(32);
  const h32 = makeCustodyTestHarness({
    stageKeyCustody: big32,
    provisionOutputCustody: async () => ({
      output_crypto: { origin_lineage_id: 'cd'.repeat(16), key_epoch: 1, dek_b64: 'D'.repeat(43) },
    }),
  });
  const spec32 = parseTaskSpec({
    workload_id: 'wl-big-32',
    image_ref: 'oci:team/base:v1',
    labels: { 'os.task/sdk_version': '1', 'os.task/entrypoint': '/app', 'os.task/output_repo': 'team/out' },
  });
  await h32.agent._executeClaimed(spec32, h32.claimedFor('wl-big-32'));
  assert.equal(h32.txns.length, 1, '32-recipient manifest (<= 400 KiB) publishes in one atomic CAS txn');
  const rawPuts32 = new Map();
  let txnBytes32 = 0;
  const txn32 = h32.txns[0]?.call ?? h32.txns[0];
  for (const op of txn32.success) {
    const raw = Buffer.from(op.value_b64, 'base64');
    assert.ok(raw.byteLength < MAX_VALUE, `key ${op.key} byteLength ${raw.byteLength} exceeded 256 KiB`);
    txnBytes32 += raw.byteLength;
    rawPuts32.set(op.key, raw);
  }
  assert.ok(txnBytes32 <= MAX_TXN_WRITE, `txn bytes ${txnBytes32} exceeded 512 KiB`);
  const manifest32 = JSON.parse(rawPuts32.get('/t/t1/results/wl-big-32/key_custody').toString('utf8'));
  assert.equal(manifest32.chunked, true);
  assert.equal(manifest32.chunk_count, 2);
  assert.equal(manifest32.wrap_count, 32);
  const joined32 = Buffer.concat([
    rawPuts32.get('/t/t1/results/wl-big-32/key_custody/0'),
    rawPuts32.get('/t/t1/results/wl-big-32/key_custody/1'),
  ]);
  assert.equal(joined32.byteLength, manifest32.total_bytes);
  assert.equal(createHash('sha384').update(joined32).digest('hex'), manifest32.sha384);
  assert.deepEqual(JSON.parse(joined32.toString('utf8')), big32);

  // Case 2: 64 recipients (~590 KiB > 512 KiB single txn) splits across fenced pre-commit txns!
  const big64 = makeBigCustody(64);
  const h64 = makeCustodyTestHarness({
    stageKeyCustody: big64,
    provisionOutputCustody: async () => ({
      output_crypto: { origin_lineage_id: 'cd'.repeat(16), key_epoch: 1, dek_b64: 'D'.repeat(43) },
    }),
  });
  const spec64 = parseTaskSpec({
    workload_id: 'wl-big-64',
    image_ref: 'oci:team/base:v1',
    labels: { 'os.task/sdk_version': '1', 'os.task/entrypoint': '/app', 'os.task/output_repo': 'team/out' },
  });
  await h64.agent._executeClaimed(spec64, h64.claimedFor('wl-big-64'));
  assert.ok(h64.txns.length >= 3, '64-recipient manifest (> 400 KiB) must stage chunks in fenced txns before final publish');
  const allPuts64 = new Map();
  const unwrapped64 = h64.txns.map(r => r?.call ?? r);
  for (const t of unwrapped64) {
    let wBytes = 0;
    assert.equal(t.compare.length, 6, 'every pre-commit and final txn must carry full CAS fence compares');
    for (const op of t.success) {
      const raw = Buffer.from(op.value_b64, 'base64');
      assert.ok(raw.byteLength < MAX_VALUE);
      wBytes += raw.byteLength;
      allPuts64.set(op.key, raw);
    }
    assert.ok(wBytes <= MAX_TXN_WRITE, `txn bytes ${wBytes} exceeded 512 KiB`);
  }
  // ResultRecord MUST only appear in the very last txn (after all chunks landed).
  for (let i = 0; i < unwrapped64.length - 1; i++) {
    assert.equal(unwrapped64[i].success.some(op => op.key === '/t/t1/results/wl-big-64'), false);
  }
  const manifest64 = JSON.parse(allPuts64.get('/t/t1/results/wl-big-64/key_custody').toString('utf8'));
  assert.equal(manifest64.chunked, true);
  assert.equal(manifest64.chunk_count, 3);
  const joined64 = Buffer.concat(
    Array.from({ length: manifest64.chunk_count }, (_, i) => allPuts64.get(`/t/t1/results/wl-big-64/key_custody/${i}`)),
  );
  assert.equal(joined64.byteLength, manifest64.total_bytes);
  assert.equal(createHash('sha384').update(joined64).digest('hex'), manifest64.sha384);
  assert.deepEqual(JSON.parse(joined64.toString('utf8')), big64);
});

test('parseTaskSpec parses optional cgroup v2 cpu_max, cpu_weight, and io_max_json labels and rejects invalid bounds', () => {
  const valid = parseTaskSpec({
    workload_id: 'wl-cg-limits',
    image_ref: 'oci:team/base:v1',
    labels: {
      'os.task/sdk_version': '1',
      'os.task/entrypoint': '/usr/bin/job',
      'os.task/output_repo': 'team/out',
      'os.task/cpu_max': '50000 100000',
      'os.task/cpu_weight': '250',
      'os.task/io_max_json': JSON.stringify(['254:0 rbps=1048576 riops=200']),
    },
  });
  assert.equal(valid.cpu_max, '50000 100000');
  assert.equal(valid.cpu_weight, 250);
  assert.deepEqual(valid.io_max, ['254:0 rbps=1048576 riops=200']);

  const badWeight = parseTaskSpec({
    workload_id: 'wl-cg-bad',
    image_ref: 'oci:team/base:v1',
    labels: {
      'os.task/sdk_version': '1',
      'os.task/entrypoint': '/usr/bin/job',
      'os.task/output_repo': 'team/out',
      'os.task/cpu_weight': '20000',
    },
  });
  assert.equal(badWeight, null);
});
