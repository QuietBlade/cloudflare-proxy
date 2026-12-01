/**
 * 零依赖本地测试：node tests/cache.mjs
 *
 * 验证「token 缓存 + Docker 拉取缓存」：
 *   1. manifest 200（env 凭据）写缓存，Cache-Control max-age=120
 *   2. blob 200 写缓存，max-age=604800
 *   3. 缓存命中直接返回，不回源
 *   4. 带 Range 的续传请求不写缓存
 *   5. 客户端自带凭据的响应不写缓存（防私库内容进共享缓存）
 *   6. 非 200 不写缓存
 *   7. token 在有效期内复用，auth 服务只打一次
 *   8. 429 空 body 被补成可读 JSON
 */

import fs from 'node:fs';

const source = fs.readFileSync(new URL('../_worker.js', import.meta.url), 'utf8');

// 在导入 worker 前注入 CacheStorage 假实现（Node 没有 caches 全局）
let store = new Map();
let putList = [];
globalThis.caches = {
  default: {
    async match(key) {
      const k = typeof key === 'string' ? key : key.url;
      const hit = store.get(k);
      return hit ? hit.clone() : null;
    },
    async put(key, val) {
      const k = typeof key === 'string' ? key : key.url;
      putList.push({ key: k, cc: val.headers.get('Cache-Control') });
      store.set(k, val.clone());
    },
  },
};

const worker = (await import(
  'data:text/javascript;base64,' + Buffer.from(source, 'utf8').toString('base64')
)).default;

const BASE = 'https://proxy.example.com';
const MANIFEST = '/v2/library/nginx/manifests/latest';
const BLOB = '/v2/library/nginx/blobs/sha256:abc123';
const CDN = 'https://cdn.example.com/blob?sig=1';
const ENV = { DOCKER_USER: 'u', DOCKER_PASS: 'p' };

let failures = 0;
let checks = 0;
let fetchCalls = [];
let tokenCalls = 0;
let pending = [];

function ok(name, cond, detail) {
  checks++;
  if (cond) console.log('PASS  ' + name);
  else { failures++; console.log('FAIL  ' + name + (detail === undefined ? '' : '  ->  ' + detail)); }
}

function json(body, status) {
  return new Response(JSON.stringify(body), { status: status || 200, headers: { 'Content-Type': 'application/json' } });
}

function challenge(scope) {
  return new Response('', {
    status: 401,
    headers: { 'WWW-Authenticate': 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="' + scope + '"' },
  });
}

const DEFAULT_SCOPE = 'repository:library/nginx:pull';

function installFetch(opts = {}) {
  fetchCalls = [];
  tokenCalls = 0;
  const scope = opts.scope || DEFAULT_SCOPE;
  globalThis.fetch = async (input, init) => {
    const isRequest = typeof input === 'object' && input !== null;
    const url = isRequest ? input.url : String(input);
    const opts0 = init || {};
    const headers = new Headers(opts0.headers || (isRequest ? input.headers : undefined));
    fetchCalls.push(url);

    if (url.includes('auth.docker.io')) {
      tokenCalls++;
      return json({ token: 'TOKEN_' + tokenCalls, expires_in: 300 });
    }
    if (url.includes('cdn.example.com')) {
      return new Response('BLOB_BYTES', { status: 200, headers: { 'content-type': 'application/octet-stream', 'content-length': '10' } });
    }
    if (url.includes('registry-1.docker.io')) {
      if (!headers.get('Authorization')) return challenge(scope);
      if (url.includes('/manifests/')) {
        if (opts.empty429) return new Response('', { status: 429, headers: { 'content-length': '0' } });
        return new Response('MANIFEST_BYTES', { status: opts.manifestStatus || 200, headers: { 'content-type': 'application/vnd.oci.image.index.v1+json', 'content-length': '14' } });
      }
      if (url.includes('/blobs/')) return new Response('', { status: 307, headers: { Location: CDN } });
      return new Response('{}', { status: 200 }); // /v2/ ping
    }
    throw new Error('unexpected fetch: ' + url);
  };
}

function resetAll() {
  store = new Map();
  putList = [];
  pending = [];
}

async function run(path, env, headers) {
  const ctx = { waitUntil: (p) => { pending.push(p); } };
  const res = await worker.fetch(
    new Request(BASE + path, { method: 'GET', headers: headers || undefined }),
    env || ENV,
    ctx,
  );
  await Promise.all(pending); // 等后台的 cache.put 完成
  return res;
}

// ---------- 1. manifest 写缓存 max-age=120 ----------
resetAll();
installFetch();
{
  await run(MANIFEST, ENV);
  ok('1.1 manifest 200 写缓存', putList.some((p) => p.key === BASE + MANIFEST), JSON.stringify(putList.map((p) => p.key)));
  ok('1.2 manifest 缓存 120s', putList.some((p) => p.cc.includes('max-age=120')), JSON.stringify(putList.map((p) => p.cc)));
}

// ---------- 2. blob 写缓存 max-age=604800 ----------
resetAll();
installFetch();
{
  await run(BLOB, ENV);
  ok('2.1 blob 200 写缓存', putList.some((p) => p.key === BASE + BLOB), JSON.stringify(putList.map((p) => p.key)));
  ok('2.2 blob 缓存 604800s', putList.some((p) => p.cc.includes('max-age=604800')), JSON.stringify(putList.map((p) => p.cc)));
}

// ---------- 3. 缓存命中直接返回，不回源 ----------
resetAll();
{
  store.set(BASE + MANIFEST, new Response('CACHED_MANIFEST', { status: 200, headers: { 'content-type': 'application/vnd.oci.image.index.v1+json' } }));
  installFetch(() => { throw new Error('should not fetch'); });
  const res = await run(MANIFEST, ENV);
  ok('3.1 缓存命中返回缓存内容', (await res.text()) === 'CACHED_MANIFEST');
  ok('3.2 命中时没有回源', fetchCalls.length === 0, 'fetchCalls=' + fetchCalls.length);
}

// ---------- 4. Range 续传不写缓存 ----------
resetAll();
installFetch();
{
  await run(BLOB, ENV, { Range: 'bytes=0-100' });
  ok('4.1 带 Range 的请求不写缓存', putList.length === 0, 'put=' + putList.length);
}

// ---------- 5. 客户端凭据的响应不写缓存 ----------
resetAll();
installFetch();
{
  const clientBasic = 'Basic ' + btoa('cu:cp');
  await run(MANIFEST, ENV, { Authorization: clientBasic });
  ok('5.1 客户端凭据响应不写缓存', putList.length === 0, 'put=' + putList.length);
}

// ---------- 6. 非 200 不写缓存 ----------
resetAll();
installFetch({ manifestStatus: 404 });
{
  await run(MANIFEST, ENV);
  ok('6.1 404 不写缓存', putList.length === 0, 'put=' + putList.length);
}

// ---------- 7. token 有效期内复用（/v2/ ping 不经响应缓存） ----------
resetAll();
installFetch({ scope: 'repository:test/unique:pull' });
{
  await run('/v2/', ENV);
  const afterFirst = tokenCalls;
  await run('/v2/', ENV);
  ok('7.1 同一 scope 的 token 复用，auth 只打一次', afterFirst === 1 && tokenCalls === 1, 'tokenCalls=' + tokenCalls);
}

// ---------- 8. 429 空 body 补可读 JSON ----------
resetAll();
installFetch({ empty429: true });
{
  const res = await run(MANIFEST, ENV);
  const body = await res.text();
  ok('8.1 429 空 body 补成可读 JSON', res.status === 429 && body.includes('HTTP_429'), 'body=' + body);
}

console.log('');
console.log(failures === 0 ? 'ALL PASS (' + checks + ' checks)' : failures + '/' + checks + ' CHECK(S) FAILED');
process.exitCode = failures === 0 ? 0 : 1;
