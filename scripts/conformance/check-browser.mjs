// Explicit CDP integration: real directory drop, no OS/server state required, plus PQC / CNSA 2.0
// dependency-isolation checks for browser/wasm targets and Cargo.lock.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtemp, mkdir, writeFile, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchBrowser } from './cdp.mjs';
import { run } from './common.mjs';
import { mountHandle, browserOptions, directoryProfile } from './fixtures.mjs';
import { ShutdownScope } from '../process.mjs';
const repoRoot=fileURLToPath(new URL('../..',import.meta.url));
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
async function checkPqcDependencyIsolation() {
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
  const lockNames=lockfilePackageNames(await readFile(join(repoRoot,'Cargo.lock'),'utf8'));
  const ed25519Hits=lockNames.filter(name=>/ed25519/i.test(name));
  assert.deepEqual(ed25519Hits,[],`forbidden ed25519 crate(s) found in Cargo.lock: ${ed25519Hits.join(', ')}`);
  console.log('PQC / CNSA 2.0 dependency isolation verified (wasm32/wasip1 aws-lc-sys=0, os-client-kernel ml-kem=0 & normal pqc-auth=0, Cargo.lock ed25519=0).');
}
const scope=new ShutdownScope();
let failure;
try {
  await checkPqcDependencyIsolation();
  const dir=await mkdtemp(join(tmpdir(),'conformance-drop-'));scope.add('fixture',()=>rm(dir,{recursive:true,force:true}));
  const source=join(dir,'source');await mkdir(source);
  await writeFile(join(source,'source.txt'),'unchanged');
  const server=await scope.acquire('HTTP listener',()=>new Promise(resolve=>{const s=createServer((_req,res)=>res.end('<!doctype html><title>Drop fixture</title>'));s.listen(0,'127.0.0.1',()=>resolve(s));}),s=>new Promise(resolve=>s.close(resolve)));
  const profile=await directoryProfile(join(dir,'profile'));
  const browser=await scope.acquire('browser',()=>launchBrowser(browserOptions({userDataDir:profile})),b=>b.close());
  const page=await browser.newPage();await page.navigate('http://127.0.0.1:'+server.address().port);
  await page.evaluate(()=>{
    window.uploads=0;window.bubbled=0;
    // Register the application-style listener before the fixture, as in OS.
    addEventListener('drop',event=>{window.bubbled++;if(event.dataTransfer.files.length)dispatchEvent(new Event('os-files'));});
    addEventListener('os-files',()=>{window.uploads++;});
  });
  await mountHandle(page,source);
  const result=await page.evaluate(async()=>({kind:window.conformanceHandle.kind,permission:await window.conformanceHandle.queryPermission({mode:'readwrite'}),uploads:window.uploads,bubbled:window.bubbled}));
  assert.deepEqual(result,{kind:'directory',permission:'granted',uploads:0,bubbled:0});
  assert.equal(await readFile(join(source,'source.txt'),'utf8'),'unchanged');
  console.log('Chromium CDP drop acquired a real directory handle without triggering upload or bubbling handlers.');
} catch(error) {failure=error;throw error;} finally {const errors=await scope.close();if(errors.length&&!failure)throw new AggregateError(errors.map(e=>e.error),'browser gate cleanup');}
