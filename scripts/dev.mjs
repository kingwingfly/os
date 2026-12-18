// Start `cf dev` with the arguments given. Archive jobs run in a container, which needs a
// Docker-compatible engine: where Docker is absent and Podman present, this starts a private
// Podman API service for the session (scripts/podman.mjs) and points `cf dev` at it, through a
// proxy that fixes up what Podman would refuse (scripts/engine-proxy.mjs).
//
// `cf` is started from its own entry point, not through npx, so the signals sent and the
// exit seen are `cf`'s. Shutdown uses the shared cleanup scope (scripts/process.mjs): the
// first SIGINT, SIGTERM or SIGHUP (a closed terminal) is passed on to `cf`, which removes
// its containers while Podman, out of reach of terminal signals, keeps serving; Podman stops
// after `cf` exits. The copy of the same signal that npm relays is not a second signal; a
// later one exits at once, and Podman then stops with its lifeline.
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { once } from 'node:events';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { needsPodman, egressImage, startPodman, configureContainerEngine, sessionDirectory } from './podman.mjs';
import { engineProxy } from './engine-proxy.mjs';
import { ShutdownScope, signalCodes } from './process.mjs';

const env={...process.env};
const cliArgs=process.argv.slice(2);
// When invoked directly inside the real repo without explicit `--persist-to` / `--env-file`,
// default `cf` state, logs, config, and cache into `<TARGET_DIR>/os/cf/` (skipped in synthetic
// test fixtures where `scripts/paths.mjs` is absent).
let cfCwd;
const pathsModuleUrl=new URL('./paths.mjs',import.meta.url);
if(existsSync(pathsModuleUrl)) {
  const {
    REPO_ROOT,
    cfStateDir,
    cfLogsDir,
    cfConfigDir,
    cfCacheDir,
    cfWorkspaceDir,
    devDir,
    prepareCfWorkspace,
  } = await import(pathsModuleUrl.href);
  const hasFlag=(flag)=>cliArgs.some(a=>a===flag||a.startsWith(flag+'='));
  if(!env.CF_SEND_TELEMETRY)env.CF_SEND_TELEMETRY='false';
  if(!env.DO_NOT_TRACK)env.DO_NOT_TRACK='1';
  if(!env.WRANGLER_LOG_PATH) {
    const logs=cfLogsDir();
    mkdirSync(logs,{recursive:true});
    env.WRANGLER_LOG_PATH=logs;
  }
  if(!env.XDG_CONFIG_HOME) {
    const cfgDir=cfConfigDir();
    mkdirSync(cfgDir,{recursive:true});
    env.XDG_CONFIG_HOME=cfgDir;
  }
  if(!env.XDG_CACHE_HOME) {
    const cacheDir=cfCacheDir();
    mkdirSync(cacheDir,{recursive:true});
    env.XDG_CACHE_HOME=cacheDir;
  }
  const cwdRel=relative(REPO_ROOT,process.cwd());
  const cwdInsideRepo=cwdRel===''||(!cwdRel.startsWith('..'+sep)&&cwdRel!=='..'&&!isAbsolute(cwdRel));
  if(cwdInsideRepo) {
    // Resolve caller-relative file flags before moving `cf dev` to the isolated workspace
    // so `<repo>/.wrangler/tmp` and `<repo>/.cloudflare/` are never created inside the repo.
    for(let i=0;i<cliArgs.length;i++) {
      for(const flag of ['--persist-to','--env-file']) {
        if(cliArgs[i]===flag&&i+1<cliArgs.length) {
          cliArgs[i+1]=resolve(cliArgs[i+1]);
        } else if(cliArgs[i].startsWith(flag+'=')) {
          cliArgs[i]=flag+'='+resolve(cliArgs[i].slice(flag.length+1));
        }
      }
    }
    cfCwd=prepareCfWorkspace(cfWorkspaceDir());
  }
  if(!hasFlag('--persist-to')) {
    const state=cfStateDir();
    mkdirSync(state,{recursive:true});
    cliArgs.push('--persist-to',state);
  }
  if(!hasFlag('--env-file')&&existsSync(join(devDir(),'.dev.vars'))) {
    cliArgs.push('--env-file',join(devDir(),'.dev.vars'));
  }
}
// After a terminal closes, writing to it fails; that must not cut the shutdown short.
for(const stream of [process.stdout,process.stderr])stream.on('error',()=>{});
const scope=new ShutdownScope();

function cfEntry() {
  const manifest=createRequire(import.meta.url).resolve('cf/package.json');
  const {bin}=JSON.parse(readFileSync(manifest,'utf8'));
  return resolve(dirname(manifest),typeof bin==='string'?bin:bin.cf);
}
// Separate `cf`-level options (`--mode`, `--profile`, `--quiet`) from dev-server flags
// (`--ip`, `--port`, `--persist-to`, `--local`, `--env-file`, ...) with `--` so `cf`'s
// top-level parser does not swallow forwarded dev-server options like `--persist-to`.
function cfDevArgs(argv) {
  if(argv.includes('--'))return ['dev',...argv];
  const cfArgs=[],serverArgs=[];
  for(let i=0;i<argv.length;i++) {
    const arg=argv[i];
    if(arg==='-m'||arg==='--mode'||arg==='--profile') {
      cfArgs.push(arg);
      if(i+1<argv.length)cfArgs.push(argv[++i]);
    } else if(arg.startsWith('--mode=')||arg.startsWith('--profile=')||arg==='-q'||arg==='--quiet') {
      cfArgs.push(arg);
    } else {
      serverArgs.push(arg);
    }
  }
  return serverArgs.length>0?['dev',...cfArgs,'--', ...serverArgs]:['dev',...cfArgs];
}
async function exit(code) {await scope.close();process.exit(code);}

if(env.OS_DEV_NO_CONTAINERS!=='1'&&needsPodman(env)) {
  let dir,podman,proxy;
  try {
    dir=sessionDirectory();
    // Removed even when a second signal exits at once.
    process.on('exit',()=>rmSync(dir,{recursive:true,force:true}));
    const egress=egressImage(env);
    podman=await startPodman(env,{socket:join(dir,'podman.sock'),allowLate:true,signal:scope.controller.signal});
    proxy=engineProxy(join(dir,'docker.sock'),{socketPath:podman.socket},{stripMemorySwappiness:true});
    await once(proxy,'listening');
    configureContainerEngine(env,{host:join(dir,'docker.sock'),egress});
    // Disposed in reverse order, after `cf`: the proxy, then Podman.
    scope.add('Podman',()=>podman.close());
    scope.add('engine proxy',()=>{proxy.destroyAllSockets();return new Promise(resolve=>proxy.close(()=>resolve()));});
    if(podman.late) {
      console.log(`Podman is still starting; containers will be available once it listens at ${podman.socket}`);
      podman.ready.then(ok=>ok?console.log('Podman is now listening.'):console.warn('Podman exited before opening its socket; containers are unavailable in this session.'));
    } else console.log(`Containers run with Podman, through ${podman.socket}`);
  } catch(error) {
    if(scope.closing)await new Promise(()=>{}); // a signal arrived: the scope is exiting
    proxy?.destroyAllSockets();proxy?.close();
    await podman?.close().catch(()=>{});
    console.warn(`Podman unavailable; starting cf dev without container bootstrap: ${error.message}`);
  }
}

let entry;
try {entry=cfEntry();}
catch(error) {console.error('cf failed to start: '+error.message);await exit(1);}
const spawnOpts=cfCwd?{stdio:'inherit',env,cwd:cfCwd}:{stdio:'inherit',env};
const cf=scope.own('cf',()=>spawn(process.execPath,[entry,...cfDevArgs(cliArgs)],spawnOpts),async child=>{
  if(child.exitCode!==null||child.signalCode!==null||child.spawnError)return;
  const exited=once(child,'exit');
  child.kill(scope.signal??'SIGTERM');
  await exited;
});
cf.on('error',error=>{cf.spawnError=error;console.error('cf failed to start: '+error.message);if(!scope.closing)void exit(1);});
cf.on('exit',(code,signal)=>{if(!scope.closing)void exit(code??signalCodes[signal]??1);});
