/**
 * 端到端冒烟测试：真实启动二进制 + 本地假订阅服务 + 全矩阵转换 + 结构校验。
 *
 *   node test/smoke.mjs
 *
 * 退出码 0 表示全部通过。
 */
import { spawn, execFileSync } from 'node:child_process';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const isWin = process.platform === 'win32';
const BIN = path.join(ROOT, 'bin', isWin ? 'subclean.exe' : 'subclean');
const CHECK_BIN = path.join(ROOT, '.runtime', isWin ? 'configcheck.exe' : 'configcheck');
const DATA = path.join(ROOT, '.runtime', 'smoke');
const PORT = Number(process.env.SMOKE_PORT || 18099);
const BASE = `http://127.0.0.1:${PORT}`;

let pass = 0;
const failures = [];

function ok(name, extra = '') {
  pass++;
  console.log(`  \x1b[32m✓\x1b[0m ${name}${extra ? '  ' + extra : ''}`);
}
function bad(name, detail) {
  failures.push(`${name}: ${detail}`);
  console.log(`  \x1b[31m✗\x1b[0m ${name}  ${detail}`);
}
function assert(name, cond, detail = '') {
  if (cond) ok(name, detail);
  else bad(name, detail || '断言失败');
}

// ---------- 假订阅服务 ----------

const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
const b64url = (s) => Buffer.from(s, 'utf8').toString('base64url');

const NODES = [
  `ss://${b64url('aes-256-gcm:demo-password')}@192.0.2.10:8388#香港01`,
  'vmess://' +
    b64(
      JSON.stringify({
        v: '2', ps: '日本02', add: '198.51.100.20', port: '443',
        id: '11111111-2222-3333-4444-555555555555', aid: '0', scy: 'auto',
        net: 'ws', type: 'none', host: 'jp.example.com', path: '/ws', tls: 'tls', sni: 'jp.example.com',
      }),
    ),
  'vless://11111111-2222-3333-4444-555555555555@203.0.113.30:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=ab12&flow=xtls-rprx-vision&type=grpc&serviceName=gs#美国03',
  'hysteria2://hypass@203.0.113.40:8443?sni=hy.example.com&obfs=salamander&obfs-password=op&up=50&down=200#新加坡04',
  'trojan://tjpass@203.0.113.50:443?sni=tj.example.com&type=ws&path=%2Fws#韩国05',
  'ssr://' + b64url(`203.0.113.60:8388:origin:aes-256-cfb:plain:${b64url('ssrpass')}/?remarks=${b64url('台湾06')}`),
  'tuic://uuid-tuic:pass-tuic@203.0.113.70:443?sni=tuic.example.com&congestion_control=bbr&udp_relay_mode=native#德国07',
  'socks5://suser:spass@203.0.113.80:1080#法国08',
  'http://huser:hpass@203.0.113.90:8080#英国09',
];

const CLASH_SUB = `proxies:
  - name: "Clash节点01"
    type: ss
    server: 203.0.113.100
    port: 8388
    cipher: aes-256-gcm
    password: demo-password
`;

function startFakeSub() {
  const plain = NODES.join('\n');
  const routes = {
    '/base64': () => b64(plain),
    '/plain': () => plain,
    '/clash': () => CLASH_SUB,
    '/fail': null,
  };
  const server = http.createServer((req, res) => {
    const body = routes[req.url];
    if (body === null) {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end('boom');
      return;
    }
    if (typeof body !== 'function') {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
    res.end(body());
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

// ---------- subclean 进程 ----------

function startServer() {
  fs.rmSync(DATA, { recursive: true, force: true });
  fs.mkdirSync(DATA, { recursive: true });
  const child = spawn(BIN, ['-addr', `127.0.0.1:${PORT}`, '-data', DATA], {
    cwd: ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const log = [];
  child.stdout.on('data', (d) => log.push(String(d)));
  child.stderr.on('data', (d) => log.push(String(d)));
  child.on('exit', (code) => {
    if (code !== 0 && code !== null) console.log('subclean exited', code, log.join(''));
  });
  return child;
}

async function waitHealthy(ms = 15000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${BASE}/api/health`);
      if (r.ok) return await r.json();
    } catch (e) {
      /* 等待 */
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error('服务未在限定时间内就绪');
}

// ---------- 工具 ----------

async function convert(params) {
  const started = Date.now();
  const res = await fetch(`${BASE}/api/convert`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(params),
  });
  const text = await res.text();
  return { res, text, ms: Date.now() - started };
}

function validate(kind, body, nodes) {
  const tmp = path.join(DATA, `out.${kind}.txt`);
  fs.writeFileSync(tmp, body, 'utf8');
  try {
    const out = execFileSync(CHECK_BIN, ['-kind', kind, '-f', tmp, '-nodes', String(nodes)], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { ok: true, detail: out.trim() };
  } catch (e) {
    return { ok: false, detail: (e.stderr || e.message || '').toString().trim() };
  }
}

function decodeStats(res) {
  try {
    return JSON.parse(res.headers.get('x-subclean-stats') || 'null');
  } catch (e) {
    return null;
  }
}

// ---------- 主流程 ----------

async function main() {
  console.log('\n=== 构建 ===');
  execFileSync('go', ['build', '-o', BIN, './cmd/subclean'], { cwd: ROOT, stdio: 'inherit' });
  execFileSync('go', ['build', '-o', CHECK_BIN, './tools/configcheck'], { cwd: ROOT, stdio: 'inherit' });
  console.log('  二进制就绪');

  const fake = await startFakeSub();
  const fakeURL = `http://127.0.0.1:${fake.address().port}`;
  const child = startServer();

  try {
    const health = await waitHealthy();
    console.log('\n=== 健康检查 ===');
    assert('health.ok', health.ok === true, JSON.stringify(health.engine));
    assert('内置方案 13 套', health.presets === 13, `presets=${health.presets}`);
    assert('输出格式 13 种', health.targets === 13, `targets=${health.targets}`);

    console.log('\n=== 首页与静态资源 ===');
    for (const p of ['/', '/app.js', '/style.css', '/favicon.svg', '/api/presets', '/api/targets']) {
      const r = await fetch(BASE + p);
      assert(`GET ${p}`, r.status === 200, `status=${r.status}`);
    }

    console.log('\n=== 输出格式矩阵（9 个协议节点） ===');
    const matrix = [
      { target: 'clash-verge', kind: 'clash', nodes: 9 },
      { target: 'clash', kind: 'clash', nodes: 9 },
      { target: 'singbox', kind: 'singbox', nodes: 8 },
      { target: 'surge', kind: 'surge', nodes: 6 },
      { target: 'surfboard', kind: 'surge', nodes: 6 },
      { target: 'quanx', kind: 'quanx', nodes: 6 },
      { target: 'loon', kind: 'loon', nodes: 8 },
      { target: 'mixed', kind: 'plain', nodes: 9 },
      { target: 'v2ray', kind: 'plain', nodes: 2 },
      { target: 'ss', kind: 'plain', nodes: 1 },
      { target: 'ssr', kind: 'plain', nodes: 1 },
      { target: 'trojan', kind: 'plain', nodes: 1 },
    ];
    for (const c of matrix) {
      const { res, text, ms } = await convert({
        target: c.target,
        url: `${fakeURL}/plain`,
        config: 'config/ACL4SSR_Mini.ini',
        emoji: true,
        udp: true,
        sort: true,
      });
      if (res.status !== 200) {
        bad(`${c.target}`, `HTTP ${res.status}: ${text.slice(0, 160)}`);
        continue;
      }
      const v = validate(c.kind, text, c.nodes);
      assert(`${c.target} → ${c.kind}`, v.ok, `${v.detail} · ${ms}ms · ${text.length}B`);
    }

    console.log('\n=== 13 套规则方案（clash + singbox） ===');
    const presets = (await (await fetch(`${BASE}/api/presets`)).json()).presets;
    for (const p of presets) {
      const { res, text } = await convert({
        target: 'clash', url: `${fakeURL}/plain`, config: p.key, emoji: true,
      });
      if (res.status !== 200) {
        bad(`方案 ${p.name} (clash)`, `HTTP ${res.status}: ${text.slice(0, 160)}`);
        continue;
      }
      const v = validate('clash', text, 9);
      assert(`方案 ${p.name}`, v.ok, `${text.length}B ${v.ok ? v.detail.replace('clash: ', '') : v.detail}`);

      const sb = await convert({ target: 'singbox', url: `${fakeURL}/plain`, config: p.key, emoji: true });
      if (sb.res.status !== 200) {
        bad(`方案 ${p.name} (singbox)`, `HTTP ${sb.res.status}: ${sb.text.slice(0, 160)}`);
        continue;
      }
      const vs = validate('singbox', sb.text, 8);
      assert(`方案 ${p.name} (singbox)`, vs.ok, `${sb.text.length}B ${vs.ok ? vs.detail.replace('singbox: ', '') : vs.detail}`);
    }

    console.log('\n=== 清洗能力 ===');
    {
      const { res, text } = await convert({
        target: 'mixed', url: `${fakeURL}/plain`, list: true, include: '香港|日本',
      });
      const lines = text.trim().split('\n').filter(Boolean);
      assert('include 过滤', res.status === 200 && lines.length === 2, `lines=${lines.length}`);
      const stats = decodeStats(res);
      assert('include 统计', stats && stats.clean.dropped_include === 7, JSON.stringify(stats && stats.clean));
    }
    {
      const { text } = await convert({
        target: 'mixed', url: `${fakeURL}/plain`, list: true, exclude: '香港|日本',
      });
      const lines = text.trim().split('\n').filter(Boolean);
      assert('exclude 过滤', lines.length === 7, `lines=${lines.length}`);
    }
    {
      const { res, text } = await convert({
        target: 'clash', url: `${fakeURL}/plain`, config: 'config/ACL4SSR_Mini.ini',
        rename: '香港@HK-`日本@JP-', emoji: true,
      });
      const stats = decodeStats(res);
      assert('重命名 + emoji', text.includes('HK-01') && text.includes('🇯🇵 JP-02') && stats.clean.renamed === 2,
        `renamed=${stats && stats.clean.renamed}`);
    }
    {
      const dup = `${fakeURL}/plain`;
      const { res } = await convert({ target: 'clash', url: `${dup}|${dup}`, config: 'config/ACL4SSR_Mini.ini' });
      const stats = decodeStats(res);
      assert('跨源去重', stats && stats.parsed === 18 && stats.clean.deduped === 9,
        `parsed=${stats && stats.parsed} deduped=${stats && stats.clean.deduped}`);
      assert('去重后仍 9 节点', stats && stats.final === 9, `final=${stats && stats.final}`);
    }
    {
      const { res, text } = await convert({
        target: 'clash', url: `${fakeURL}/base64`, config: 'config/ACL4SSR_Mini.ini', sort: true,
      });
      assert('base64 订阅源', res.status === 200 && text.includes('香港01'));
    }
    {
      const { res, text } = await convert({
        target: 'clash', url: `${fakeURL}/clash`, config: 'config/ACL4SSR_Mini.ini',
      });
      assert('Clash YAML 订阅源', res.status === 200 && text.includes('Clash节点01'));
    }

    console.log('\n=== 规则与分组 ===');
    {
      // 关掉硬化与服务分流，单独验证基础方案
      const { text } = await convert({
        target: 'clash', url: `${fakeURL}/plain`, config: 'config/ACL4SSR_Mini.ini', emoji: true,
        services: 'off', dns: false, fakeip: false, sniff: false, noipv6: false, ntp: false, fp: false,
      });
      assert('Mini 五个分组', (text.match(/^  - name: /gm) || []).length === 5,
        `groups=${(text.match(/^  - name: /gm) || []).length}`);
      assert('全球直连组引用', text.includes("- 'DIRECT'") && text.includes("- '🚀 节点选择'"));
      assert('MATCH 兜底', /- 'MATCH,/.test(text));
      assert('规则含 GEOIP', text.includes('GEOIP,CN'));
    }
    {
      const { text } = await convert({
        target: 'clash', url: `${fakeURL}/plain`, config: 'config/ACL4SSR_Mini.ini', emoji: true,
        'egress.claude': 'jp', 'egress.x': 'direct',
      });
      assert('DNS 防泄露', text.includes('respect-rules: true') && text.includes('proxy-server-nameserver'));
      assert('流量嗅探', text.includes('sniffer:') && text.includes('parse-pure-ip: true'));
      assert('禁用 IPv6', /\nipv6: false/.test(text));
      assert('NTP 直连', text.includes('DST-PORT,123,DIRECT'));
      assert('TLS 指纹', text.includes("client-fingerprint: 'chrome'"));

      const groups = text.match(/^  - name: '([^']+)'/gm) || [];
      assert('Claude 与服务组', groups.some((g) => g.includes('🤖 Claude')) && groups.some((g) => g.includes('💬 ChatGPT')));
      const claudeBlock = text.split("- name: '🤖 Claude'")[1] || '';
      assert('Claude 默认日本', claudeBlock.slice(0, 120).includes("'🇯🇵 日本'"));
      assert('Claude 分流规则', text.includes('DOMAIN-SUFFIX,claude.ai,🤖 Claude'));
      assert('直连出口不建组', !groups.some((g) => g.includes('🐦 X')));
      assert('直连出口规则', text.includes('DOMAIN-SUFFIX,x.com,DIRECT'));

      const svc = await (await fetch(`${BASE}/api/services`)).json();
      assert('服务清单接口', svc.services.length >= 8 && svc.regions.length >= 20,
        `services=${svc.services.length} regions=${svc.regions.length}`);
      const cats = (svc.categories || []).map((c) => c.name).join(',');
      assert('一级分类', cats === 'AI,社媒,即时通讯,电商', cats);
      const subNames = (svc.categories || []).flatMap((c) => c.subs.map((s) => c.name + '/' + s.name));
      assert('二级分类', subNames.includes('AI/对话助手') && subNames.includes('即时通讯/即时通讯') && subNames.includes('电商/跨境平台'),
        subNames.join(' | '));
      const imCat = (svc.categories || []).find((c) => c.name === '即时通讯');
      const imIDs = imCat ? imCat.subs.flatMap((s) => s.services).sort().join(',') : '';
      assert('即时通讯独立一级分类', imIDs === 'telegram,whatsapp', imIDs);
      assert('默认启用全部服务',
        (svc.default_enabled || []).length === svc.services.length,
        `default_enabled=${(svc.default_enabled || []).length}/${svc.services.length}`);
      const claude = svc.services.find((s) => s.id === 'claude');
      assert('Claude 禁选依据', !!claude.region_source && claude.region_checked === '2026-12-12',
        `${claude.region_source} @ ${claude.region_checked}`);
      assert('Claude 台湾可用/香港禁选',
        claude.supported.includes('tw') && !claude.supported.includes('hk') && !claude.supported.includes('mo'),
        `supported=${claude.supported.length}`);
      const gemini = svc.services.find((s) => s.id === 'gemini');
      assert('Gemini 港澳台可用', gemini.supported.includes('hk') && gemini.supported.includes('mo') && gemini.supported.includes('tw'));
      const ozon = svc.services.find((s) => s.id === 'ozon');
      assert('Ozon 不禁选（无官方清单）', ozon.supported.length === svc.regions.length,
        `supported=${ozon.supported.length}/${svc.regions.length}`);

      const doc = await fetch(`${BASE}/api/doctor`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ config: text, expect: 'jp', offline: true }),
      });
      const rep = await doc.json();
      assert('doctor 返回检查项', Array.isArray(rep.checks) && rep.checks.length >= 8,
        `checks=${rep.checks ? rep.checks.length : 0}`);
      assert('doctor 配置项通过', rep.checks.filter((c) => c.area === '配置' && c.status === 'fail').length === 0);
      assert('doctor 离线跳过联网', rep.checks.some((c) => c.name === 'NTP 偏差' && c.status === 'skip'));
    }
    {
      const off = await convert({
        target: 'clash', url: `${fakeURL}/plain`, config: 'config/ACL4SSR_Mini.ini',
        services: 'off', dns: '0', fakeip: '0', sniff: '0', noipv6: '0', ntp: '0', fp: '0',
      });
      assert('硬化可全部关闭', off.res.status === 200 && !off.text.includes('sniffer:') && !off.text.includes('respect-rules'));
    }
    {
      const r = await fetch(`${BASE}/rules/source?src=${encodeURIComponent('rules/ACL4SSR/Clash/Telegram.list')}`);
      const j = await r.json();
      assert('规则集 JSON 源', r.status === 200 && j.version === 1 && Array.isArray(j.rules) && j.rules.length > 0);
    }

    console.log('\n=== 短链 ===');
    {
      const long = `${BASE}/sub?target=clash&url=${encodeURIComponent(fakeURL + '/plain')}`;
      const r = await fetch(`${BASE}/api/shorten`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url: long }),
      });
      const j = await r.json();
      assert('创建短链', r.status === 201 && j.id && j.url.includes('/s/'), JSON.stringify(j));
      const follow = await fetch(j.url, { redirect: 'manual' });
      assert('短链 302', follow.status === 302, `status=${follow.status}`);
      const loc = follow.headers.get('location');
      assert('短链跳转正确', loc === long, loc.slice(0, 80));
      const miss = await fetch(`${BASE}/s/nonexistent123`);
      assert('短链 404', miss.status === 404);
    }

    console.log('\n=== 自定义规则上传 ===');
    {
      const ini =
        '[custom]\n' +
        'ruleset=🎯 全球直连,rules/ACL4SSR/Clash/ChinaDomain.list\n' +
        'ruleset=🚀 节点选择,[]GEOIP,CN\n' +
        'ruleset=🐟 漏网之鱼,[]FINAL\n' +
        'custom_proxy_group=🚀 节点选择`select`.*\n' +
        'custom_proxy_group=🎯 全球直连`select`[]DIRECT`[]🚀 节点选择\n' +
        'custom_proxy_group=🐟 漏网之鱼`select`[]🚀 节点选择`[]DIRECT\n';
      const up = await fetch(`${BASE}/api/config`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ content: ini }),
      });
      const j = await up.json();
      assert('上传 INI', up.status === 201 && j.url.includes('/configs/'), JSON.stringify(j));
      const back = await fetch(j.url);
      assert('回读 INI', (await back.text()) === ini);
      const { res, text } = await convert({
        target: 'clash', url: `${fakeURL}/plain`, config: j.url,
      });
      assert('用上传配置转换', res.status === 200 && text.includes('🎯 全球直连') && text.includes('MATCH,'),
        `status=${res.status}`);
    }

    console.log('\n=== 错误语义 ===');
    {
      const cases = [
        { name: '无来源 400', params: { target: 'clash' }, status: 400, msg: '请先添加订阅链接' },
        { name: '未知格式 400', params: { target: 'xxx', url: NODES[0] }, status: 400, msg: '请选择支持的客户端格式' },
        { name: '非法来源 400', params: { target: 'clash', url: 'gopher://x' }, status: 400, msg: '请填写有效的订阅 URL' },
        { name: '非法规则 400', params: { target: 'clash', url: NODES[0], config: 'config/none.ini' }, status: 400, msg: '请选择内置规则' },
        { name: '协议不兼容 422', params: { target: 'v2ray', url: NODES[0] }, status: 422, msg: '没有可用节点' },
        { name: '全源失败 502', params: { target: 'clash', url: `${fakeURL}/fail` }, status: 502, msg: '订阅拉取失败' },
      ];
      for (const c of cases) {
        const { res, text } = await convert(c.params);
        let msg = '';
        try { msg = JSON.parse(text).error; } catch (e) { msg = text; }
        assert(c.name, res.status === c.status && msg.includes(c.msg), `status=${res.status} msg=${msg.slice(0, 60)}`);
      }
      const partial = await convert({ target: 'clash', url: `${fakeURL}/plain|${fakeURL}/fail`, config: 'config/ACL4SSR_Mini.ini' });
      const stats = decodeStats(partial.res);
      assert('部分源失败仍 200', partial.res.status === 200 && stats.sources_failed === 1,
        `failed=${stats && stats.sources_failed}`);
    }

    console.log('\n=== 性能 ===');
    {
      const cold = await convert({ target: 'clash', url: `${fakeURL}/plain`, config: 'config/ACL4SSR_Full.ini' });
      const warm = await convert({ target: 'clash', url: `${fakeURL}/plain`, config: 'config/ACL4SSR_Full.ini' });
      assert('冷启动转换 < 3000ms', cold.ms < 3000, `${cold.ms}ms ${cold.text.length}B`);
      assert('热转换 < 800ms', warm.ms < 800, `${warm.ms}ms ${warm.text.length}B`);
    }
  } finally {
    child.kill();
    fake.close();
  }

  console.log('\n=== 结果 ===');
  console.log(`通过 ${pass} 项，失败 ${failures.length} 项`);
  if (failures.length) {
    for (const f of failures) console.log('  ✗ ' + f);
    process.exit(1);
  }
  console.log('\x1b[32m全部通过\x1b[0m');
}

main().catch((e) => {
  console.error('\n冒烟测试异常:', e);
  process.exit(1);
});
