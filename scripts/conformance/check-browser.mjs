// Explicit CDP integration: real directory drop, no OS/server state required, plus PQC / CNSA 2.0
// dependency-isolation checks for browser/wasm targets and Cargo.lock, and raw dist/*.wasm < 25 MiB gate.
import assert from 'node:assert/strict';
import { realpathSync } from 'node:fs';
import { createServer } from 'node:http';
import { mkdtemp, mkdir, writeFile, rm, readFile, readdir, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, relative, posix, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchBrowser } from './cdp.mjs';
import { run } from './common.mjs';
import { captureDirectoryDrop, mountHandle, browserOptions, directoryProfile } from './fixtures.mjs';
import { ShutdownScope } from '../process.mjs';
import { defaultDistDir } from '../paths.mjs';
const repoRoot=fileURLToPath(new URL('../..',import.meta.url));
export const MAX_RAW_WASM_BYTES=25*1024*1024; // 26,214,400 bytes
function formatMiB(bytes) {
  return (bytes/(1024*1024)).toFixed(2)+' MiB';
}
function formatBytesAndHeadroom(bytes,limit=MAX_RAW_WASM_BYTES) {
  const headroom=limit-bytes;
  const headroomLabel=headroom>=0
    ? `headroom ${headroom} bytes (${formatMiB(headroom)})`
    : `over by ${-headroom} bytes (${formatMiB(-headroom)})`;
  return `${bytes} bytes (${formatMiB(bytes)}, ${headroomLabel})`;
}
async function collectWasmFiles(distDir,dir=distDir,out=[]) {
  const entries=await readdir(dir,{withFileTypes:true});
  for(const entry of entries) {
    const full=join(dir,entry.name);
    if(entry.isDirectory()) {
      await collectWasmFiles(distDir,full,out);
    } else if(entry.name.toLowerCase().endsWith('.wasm')) {
      const info=await stat(full);
      if(info.isFile()) {
        const rel=relative(distDir,full).split(sep).join(posix.sep);
        out.push({rel:`dist/${rel}`,bytes:info.size});
      }
    }
  }
  return out;
}
export async function checkWasmAssetSizes({
  distDir=defaultDistDir(),
  requireDist=process.env.REQUIRE_DIST==='1'||process.argv.includes('--require-dist'),
  maxBytes=MAX_RAW_WASM_BYTES,
}={}) {
  let distInfo;
  try {
    distInfo=await stat(distDir);
  } catch(error) {
    if(error?.code==='ENOENT') {
      if(requireDist) {
        assert.fail(`WASM size gate failed: ${distDir} is missing (required by REQUIRE_DIST=1 / --require-dist). Build dist/ first.`);
      }
      console.log('WASM size gate skipped: dist/ is absent in this fresh worktree (pass --require-dist or REQUIRE_DIST=1 to require built assets).');
      return {skipped:true,reason:'dist-missing',files:[]};
    }
    throw error;
  }
  assert(distInfo.isDirectory(),`WASM size gate failed: ${distDir} is not a directory`);
  const wasmFiles=(await collectWasmFiles(distDir)).sort((a,b)=>a.rel.localeCompare(b.rel));
  if(wasmFiles.length===0) {
    if(requireDist) {
      assert.fail(`WASM size gate failed: ${distDir} contains no .wasm files (required by REQUIRE_DIST=1 / --require-dist).`);
    }
    console.log('WASM size gate skipped: dist/ contains no .wasm files (pass --require-dist or REQUIRE_DIST=1 to require built assets).');
    return {skipped:true,reason:'no-wasm-files',files:[]};
  }
  let largest=wasmFiles[0];
  for(const file of wasmFiles) {
    if(file.bytes>largest.bytes)largest=file;
  }
  const clientKernel=wasmFiles.find(file=>file.rel==='dist/client_kernel_bg.wasm')??null;
  const kernelSummary=clientKernel
    ? formatBytesAndHeadroom(clientKernel.bytes,maxBytes)
    : 'absent';
  const summary=`largest=${largest.rel}=${formatBytesAndHeadroom(largest.bytes,maxBytes)}; dist/client_kernel_bg.wasm=${kernelSummary}`;
  const oversized=wasmFiles.filter(file=>file.bytes>maxBytes);
  if(oversized.length>0) {
    const details=oversized.map(file=>`${file.rel}: ${formatBytesAndHeadroom(file.bytes,maxBytes)}`).join('; ');
    assert.fail(`Raw WASM asset(s) exceed ${maxBytes} bytes (25 MiB): ${details} [${summary}]`);
  }
  // Phase 2/3 (#133/#134): dual publisher keygen/signing exports stay strictly inside lazy-loaded
  // `dist/pqc_auth_bg.wasm` (`dist/pqc-auth.js`), never inside `dist/client_kernel.js`.
  try {
    const kernelGlue=await readFile(join(distDir,'client_kernel.js'),'utf8');
    assert(
      !kernelGlue.includes('wasm_generate_publisher_key')
        && !kernelGlue.includes('wasm_sign_publisher_dual')
        && !kernelGlue.includes('wasm_sign_wrapped_publisher_dual'),
      'publisher keygen/SLH-DSA signing export leaked into dist/client_kernel.js',
    );
  } catch(error) {
    if(error?.code!=='ENOENT') throw error;
  }
  console.log(`Raw WASM size gate verified (${wasmFiles.length} .wasm file(s) <= ${maxBytes} bytes / 25 MiB): ${summary}.`);
  return {skipped:false,files:wasmFiles,largest,clientKernel};
}
export const FORBIDDEN_WASM_TPM2_RE=/^(os-tpm2|tss-esapi|tss-esapi-sys|tpm2|tpm-protocol|tcti)/i;
export const FORBIDDEN_WASM_GUI_RE=/^(os-native-gui|tao|wry|wgpu|softbuffer|winit|gtk|gdk|webkit|javascriptcore)/i;
export const FORBIDDEN_WASM_NATIVE_NET_DB_RE=/^(rusqlite|libsqlite3-sys|hyper|hyper-util|http-body-util|tungstenite|tokio-tungstenite|tonic|tonic-prost|prost|h2)$/i;
export const WASM_TPM2_ISOLATION_CHECKS=Object.freeze([
  {args:['--workspace','--target','wasm32-unknown-unknown'],allowWorkspaceRootOsTpm2:true},
  {args:['--workspace','--target','wasm32-wasip1'],allowWorkspaceRootOsTpm2:true},
  {args:['--target','wasm32-unknown-unknown','-p','os-client-kernel'],allowWorkspaceRootOsTpm2:false},
  {args:['--target','wasm32-unknown-unknown','-p','os-client-kernel','-e','normal'],allowWorkspaceRootOsTpm2:false},
  {args:['--target','wasm32-unknown-unknown','-p','os-ui','-e','normal'],allowWorkspaceRootOsTpm2:false},
  {args:['--target','wasm32-unknown-unknown','-p','pqc-verify','-e','normal'],allowWorkspaceRootOsTpm2:false},
  {args:['--target','wasm32-unknown-unknown','-p','pqc-auth','-e','normal'],allowWorkspaceRootOsTpm2:false},
  {args:['--target','wasm32-unknown-unknown','-p','pqc-tunnel','--features','wasm','-e','normal'],allowWorkspaceRootOsTpm2:false},
  {args:['--target','wasm32-unknown-unknown','-p','os','-e','normal'],allowWorkspaceRootOsTpm2:false},
  {args:['--target','wasm32-wasip1','-p','os-utilities'],allowWorkspaceRootOsTpm2:false},
  {args:['--target','wasm32-wasip1','-p','os-utilities','-e','normal'],allowWorkspaceRootOsTpm2:false},
  {args:['--target','wasm32-wasip1','-p','os-services'],allowWorkspaceRootOsTpm2:false},
  {args:['--target','wasm32-wasip1','-p','os-services','-e','normal'],allowWorkspaceRootOsTpm2:false},
]);
export function parseCargoTreeDepthEntries(out) {
  const entries=[];
  for(const line of out.split('\n')) {
    const m=/^(\d+)([A-Za-z0-9_-]+)\s+v/.exec(line.trim());
    if(m)entries.push({depth:Number(m[1]),name:m[2]});
  }
  return entries;
}
export function findForbiddenNativeTpm2Crates(entries,{allowWorkspaceRootOsTpm2=false}={}) {
  const hits=new Set();
  for(const item of entries) {
    const name=typeof item==='string'?item:item?.name;
    const depth=typeof item==='string'?1:Number(item?.depth??1);
    if(typeof name!=='string'||!FORBIDDEN_WASM_TPM2_RE.test(name))continue;
    // When `crates/os-tpm2` is registered as a native-only workspace member, `--workspace`
    // emits `os-tpm2` at depth 0 as a workspace root even when ZERO crates depend on it for
    // wasm32. Any depth >= 1 dependency edge or any other native TPM2 crate MUST fail.
    if(allowWorkspaceRootOsTpm2&&depth===0&&name==='os-tpm2')continue;
    hits.add(name);
  }
  return [...hits].sort();
}
function cargoTreeDepthEntries(args) {
  const out=run('cargo',['tree','--offline',...args,'--prefix','depth','-f','{p}'],{cwd:repoRoot});
  const entries=parseCargoTreeDepthEntries(out);
  assert(entries.length>0,`cargo tree returned no packages for: ${args.join(' ')}`);
  return entries;
}
export function findForbiddenNativeGuiCrates(entries,{allowWorkspaceRootOsNativeGui=false}={}) {
  const hits=new Set();
  for(const item of entries) {
    const name=typeof item==='string'?item:item?.name;
    const depth=typeof item==='string'?1:Number(item?.depth??1);
    if(typeof name!=='string'||!FORBIDDEN_WASM_GUI_RE.test(name))continue;
    if(allowWorkspaceRootOsNativeGui&&depth===0&&name==='os-native-gui')continue;
    hits.add(name);
  }
  return [...hits].sort();
}
export function findForbiddenNativeNetDbCrates(entries) {
  const hits=new Set();
  for(const item of entries) {
    const name=typeof item==='string'?item:item?.name;
    if(typeof name!=='string'||!FORBIDDEN_WASM_NATIVE_NET_DB_RE.test(name))continue;
    hits.add(name);
  }
  return [...hits].sort();
}
export function checkWasmTpm2DependencyIsolation() {
  for(const {args,allowWorkspaceRootOsTpm2} of WASM_TPM2_ISOLATION_CHECKS) {
    const entries=cargoTreeDepthEntries(args);
    const hits=findForbiddenNativeTpm2Crates(entries,{allowWorkspaceRootOsTpm2});
    assert.deepEqual(
      hits,
      [],
      `forbidden native TPM2 crate(s) [${hits.join(', ')}] found in cargo tree ${args.join(' ')}`,
    );
    const guiHits=findForbiddenNativeGuiCrates(entries,{allowWorkspaceRootOsNativeGui:allowWorkspaceRootOsTpm2});
    assert.deepEqual(
      guiHits,
      [],
      `forbidden native GUI crate(s) [${guiHits.join(', ')}] found in cargo tree ${args.join(' ')}`,
    );
    const nativeNetDbHits=findForbiddenNativeNetDbCrates(entries);
    assert.deepEqual(
      nativeNetDbHits,
      [],
      `forbidden native net/db crate(s) [${nativeNetDbHits.join(', ')}] found in cargo tree ${args.join(' ')}`,
    );
  }
  // Headless `crates/os-native` MUST stay strictly zero-GUI-deps (#148).
  const headlessNativeGuiHits=findForbiddenNativeGuiCrates(
    cargoTreeDepthEntries(['-p','os-native']),
    {allowWorkspaceRootOsNativeGui:false},
  );
  assert.deepEqual(
    headlessNativeGuiHits,
    [],
    `forbidden native GUI crate(s) [${headlessNativeGuiHits.join(', ')}] leaked into headless os-native`,
  );
  return {checked:WASM_TPM2_ISOLATION_CHECKS.length,headlessNativeGuiZero:true};
}
function cargoTreePackages(args) {
  const out=run('cargo',['tree','--offline',...args,'--prefix','none','-f','{p}'],{cwd:repoRoot});
  const names=new Set();
  for(const line of out.split('\n')) {
    const m=/^([A-Za-z0-9_-]+)\s+v/.exec(line.trim());
    if(m)names.add(m[1]);
  }
  assert(names.size>0,`cargo tree returned no packages for: ${args.join(' ')}`);
  return names;
}
function lockfilePackageNames(lockText) {
  const names=[];let inPackage=false;
  for(const raw of lockText.split('\n')) {
    const line=raw.trim();
    if(line==='[[package]]'){inPackage=true;continue;}
    if(line.startsWith('[')){inPackage=false;continue;}
    if(!inPackage)continue;
    const m=/^name\s*=\s*"([^"]+)"$/.exec(line);
    if(m)names.push(m[1]);
  }
  assert(names.length>0,'Cargo.lock contained no [[package]] entries');
  return names;
}
export async function checkPqcDependencyIsolation() {
  const treeChecks=[
    {forbidden:'aws-lc-sys',args:['--workspace','--target','wasm32-unknown-unknown']},
    {forbidden:'aws-lc-sys',args:['--workspace','--target','wasm32-wasip1']},
    {forbidden:'ml-kem',args:['--target','wasm32-unknown-unknown','-p','os-client-kernel']},
    {forbidden:'pqc-auth',args:['--target','wasm32-unknown-unknown','-p','os-client-kernel','-e','normal']},
  ];
  for(const {forbidden,args} of treeChecks) {
    const pkgs=cargoTreePackages(args);
    assert(!pkgs.has(forbidden),`forbidden crate '${forbidden}' found in cargo tree ${args.join(' ')}`);
  }
  // Phase 6 (#137): native TPM2 crates (`os-tpm2`, `tss-esapi*`, `tpm2*`, `tpm-protocol*`, `tcti*`)
  // MUST stay completely excluded from all browser `wasm32-unknown-unknown` and WASI `wasm32-wasip1`
  // dependency trees.
  checkWasmTpm2DependencyIsolation();
  // Phase 3 (#134): `os-image/signing` MUST stay excluded from `os-client-kernel` wasm32 normal
  // deps so `client_kernel_bg.wasm` compiles zero signing/keygen code.
  const imgFeatureTree=run(
    'cargo',
    ['tree','--offline','--target','wasm32-unknown-unknown','-p','os-client-kernel','-e','normal,features','-i','os-image'],
    {cwd:repoRoot},
  );
  assert(
    !imgFeatureTree.includes('feature "signing"') && !imgFeatureTree.includes('os-image feature "default"'),
    `forbidden os-image signing/default feature enabled in os-client-kernel wasm32 normal deps:\n${imgFeatureTree}`,
  );
  const pqcAuthPkgs=cargoTreePackages(['--target','wasm32-unknown-unknown','-p','pqc-auth','-e','normal']);
  assert(pqcAuthPkgs.has('slh-dsa'),'expected slh-dsa in pqc-auth wasm32 normal deps for publisher keygen');
  const lockNames=lockfilePackageNames(await readFile(join(repoRoot,'Cargo.lock'),'utf8'));
  const ed25519Hits=lockNames.filter(name=>/ed25519/i.test(name));
  assert.deepEqual(ed25519Hits,[],`forbidden ed25519 crate(s) found in Cargo.lock: ${ed25519Hits.join(', ')}`);
  const coreutilsLockNames=lockfilePackageNames(await readFile(join(repoRoot,'crates/coreutils/Cargo.lock'),'utf8'));
  const coreutilsEd25519=coreutilsLockNames.filter(name=>/ed25519/i.test(name));
  assert.deepEqual(coreutilsEd25519,[],`forbidden ed25519 crate(s) found in crates/coreutils/Cargo.lock: ${coreutilsEd25519.join(', ')}`);
  console.log('PQC / CNSA 2.0, TPM2, Native-GUI, & Native-Net/DB WASM dependency isolation verified (wasm32/wasip1 aws-lc-sys=0, native-tpm2=0, native-gui=0, native-net-db=0; os-client-kernel ml-kem=0 & normal pqc-auth=0; pqc-auth hosts slh-dsa publisher keygen; Cargo.lock ed25519=0).');
}
const isMain=Boolean(process.argv[1])&&realpathSync(resolve(process.argv[1]))===realpathSync(fileURLToPath(import.meta.url));
if(isMain) {
  const scope=new ShutdownScope();
  let failure;
  try {
    await checkPqcDependencyIsolation();
    await checkWasmAssetSizes();
    const dir=await mkdtemp(join(tmpdir(),'conformance-drop-'));scope.add('fixture',()=>rm(dir,{recursive:true,force:true}));
    const source=join(dir,'source');await mkdir(source);
    const ungranted=join(dir,'ungranted');await mkdir(ungranted);
    await writeFile(join(source,'source.txt'),'unchanged');
    const server=await scope.acquire('HTTP listener',()=>new Promise(resolve=>{const s=createServer((_req,res)=>res.end('<!doctype html><title>Drop fixture</title>'));s.listen(0,'127.0.0.1',()=>resolve(s));}),s=>new Promise(resolve=>s.close(resolve)));
    const origin='http://127.0.0.1:'+server.address().port;
    const profile=await directoryProfile(join(dir,'profile'),{origin,paths:[source]});
    const browser=await scope.acquire('browser',()=>launchBrowser(browserOptions({userDataDir:profile})),b=>b.close());
    const page=await browser.newPage();await page.navigate(origin);
    await page.evaluate(()=>{
      window.uploads=0;window.bubbled=0;
      // Register the application-style listener before the fixture, as in OS.
      addEventListener('drop',event=>{window.bubbled++;if(event.dataTransfer.files.length)dispatchEvent(new Event('os-files'));});
      addEventListener('os-files',()=>{window.uploads++;});
    });
    // Negative control: an ungranted sibling directory MUST NOT inherit readwrite permission.
    await page.evaluate(captureDirectoryDrop);
    try {
      await page.dispatchDragFiles(500,300,[ungranted]);
      const ungrantedResult=await page.evaluate(async()=>{
        const handle=await window.conformanceHandle;
        return {kind:handle.kind,permission:await handle.queryPermission({mode:'readwrite'}),uploads:window.uploads,bubbled:window.bubbled};
      });
      assert.equal(ungrantedResult.kind,'directory');
      assert.notEqual(ungrantedResult.permission,'granted','ungranted directory must not receive readwrite grant');
      assert.equal(ungrantedResult.uploads,0);
      assert.equal(ungrantedResult.bubbled,0);
    } finally {
      await page.evaluate(()=>{document.getElementById('os-conformance-drop-shield')?.remove();}).catch(()=>{});
    }
    await mountHandle(page,source);
    const result=await page.evaluate(async()=>({kind:window.conformanceHandle.kind,permission:await window.conformanceHandle.queryPermission({mode:'readwrite'}),uploads:window.uploads,bubbled:window.bubbled}));
    assert.deepEqual(result,{kind:'directory',permission:'granted',uploads:0,bubbled:0});
    assert.equal(await readFile(join(source,'source.txt'),'utf8'),'unchanged');
    console.log('Chromium CDP drop acquired a real directory handle without triggering upload or bubbling handlers (and kept ungranted sibling directory gated).');
  } catch(error) {failure=error;throw error;} finally {const errors=await scope.close();if(errors.length&&!failure)throw new AggregateError(errors.map(e=>e.error),'browser gate cleanup');}
}
