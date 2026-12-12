/* 订阅清洗台 · 控制台（零依赖） */
(function () {
  'use strict';

  var DEMO = [
    'ss://YWVzLTI1Ni1nY206ZGVtby1wYXNzd29yZA@192.0.2.10:8388#Demo-HongKong',
    'ss://YWVzLTI1Ni1nY206ZGVtby1wYXNzd29yZA@198.51.100.20:8388#Demo-Tokyo'
  ].join('\n');

  var OPTIONS = [
    { key: 'emoji', label: '地区旗帜 emoji', def: true },
    { key: 'udp', label: '启用 UDP', def: true },
    { key: 'tfo', label: 'TCP Fast Open', def: false },
    { key: 'sort', label: '按名称排序', def: false },
    { key: 'append_type', label: '名称追加协议', def: false },
    { key: 'scv', label: '跳过证书校验', def: false },
    { key: 'fdn', label: '过滤无效节点', def: true },
    { key: 'list', label: '输出纯文本节点', def: false }
  ];

  // 安全与一致性开关（前六项默认开）
  var HARDENING = [
    { key: 'dns', label: 'DNS 防泄露', def: true },
    { key: 'fakeip', label: 'fake-ip 防污染', def: true },
    { key: 'noipv6', label: '禁用 IPv6', def: true },
    { key: 'sniff', label: '流量嗅探', def: true },
    { key: 'ntp', label: 'NTP 直连', def: true },
    { key: 'fp', label: 'TLS 指纹 chrome', def: true },
    { key: 'ailock', label: '出口锁定', def: false }
  ];

  var state = {
    source: '',
    target: 'clash-verge',
    preset: 'config/ACL4SSR_Mini.ini',
    backend: '',
    customConfig: '',
    include: '',
    exclude: '',
    rename: '',
    filename: '',
    healthcheck: '',
    options: {},
    hardening: {},
    services: {},
    serviceTab: '',
    serviceDefs: [],
    regions: [],
    categories: [],
    reach: {},
    lastConfig: '',
    targets: [],
    presets: []
  };

  OPTIONS.forEach(function (o) { state.options[o.key] = o.def; });
  HARDENING.forEach(function (h) { state.hardening[h.key] = h.def; });

  var $ = function (id) { return document.getElementById(id); };
  var el = {};

  function cacheEls() {
    [
      'source', 'target-search', 'target-list', 'target-help',
      'preset-search', 'preset-list', 'preset-help',
      'include', 'exclude', 'rename', 'filename', 'healthcheck',
      'options', 'backend', 'custom-config', 'upload-config', 'config-file', 'upload-result',
      'link', 'link-bytes', 'preview', 'copy-link', 'shorten', 'import',
      'short-box', 'short-url', 'copy-short', 'status', 'stats', 'preview-box',
      'pick-file', 'file', 'demo', 'clear', 'source-count',
      'health', 'theme-toggle', 'toggle-advanced', 'advanced', 'notice',
      'hardening', 'service-table', 'service-tabs', 'toggle-security', 'security',
      'run-doctor', 'doctor-box', 'doctor-hint',
      'reach-proxy', 'reach-targets', 'run-reach', 'reach-all', 'reach-none', 'reach-hint', 'reach-results'
    ].forEach(function (id) { el[camel(id)] = $(id); });
  }

  function camel(s) { return s.replace(/-([a-z])/g, function (_, c) { return c.toUpperCase(); }); }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function splitSources(text) {
    return String(text || '')
      .split(/[\r\n|\s]+/)
      .map(function (s) { return s.trim(); })
      .filter(Boolean);
  }

  function setStatus(msg, kind) {
    el.status.textContent = msg || '';
    el.status.className = 'status' + (kind ? ' ' + kind : '');
  }

  function b64decode(s) {
    try {
      var pad = s.replace(/-/g, '+').replace(/_/g, '/');
      while (pad.length % 4) pad += '=';
      return decodeURIComponent(escape(atob(pad)));
    } catch (e) {
      return '';
    }
  }

  // ---------- 数据加载 ----------

  function loadMeta() {
    fetch('/api/targets').then(function (r) { return r.json(); }).then(function (d) {
      state.targets = (d && d.targets) || [];
      renderTargets();
    }).catch(function () { /* 忽略 */ });

    fetch('/api/presets').then(function (r) { return r.json(); }).then(function (d) {
      state.presets = (d && d.presets) || [];
      renderPresets();
    }).catch(function () { /* 忽略 */ });

    fetch('/api/services').then(function (r) { return r.json(); }).then(function (d) {
      state.serviceDefs = (d && d.services) || [];
      state.regions = (d && d.regions) || [];
      state.categories = (d && d.categories) || [];
      var defaults = (d && d.default_enabled) || [];
      state.serviceDefs.forEach(function (s) {
        if (!state.services[s.id]) {
          state.services[s.id] = { on: defaults.indexOf(s.id) >= 0, egress: '' };
        }
      });
      renderHardening();
      renderServices();
      initReachTargets();
      renderReachTargets();
      refreshLink();
    }).catch(function () { /* 忽略 */ });

    fetch('/api/health').then(function (r) { return r.json(); }).then(function (d) {
      if (d && d.ok) {
        el.health.textContent = (d.engine && d.engine.version) || '引擎就绪';
        el.health.className = 'pill pill-ok';
        var s = [];
        if (typeof d.presets === 'number') s.push(d.presets + ' 套方案');
        if (typeof d.shortlinks === 'number') s.push(d.shortlinks + ' 条短链');
        el.notice.textContent = s.join(' · ');
      } else {
        throw new Error('bad');
      }
    }).catch(function () {
      el.health.textContent = '后端未就绪';
      el.health.className = 'pill pill-bad';
    });
  }

  // ---------- 渲染选项 ----------

  function renderTargets() {
    var q = (el.targetSearch.value || '').trim().toLowerCase();
    var groups = {};
    var order = [];
    state.targets.forEach(function (t) {
      var hay = [t.label, t.description, t.keywords, t.group].join(' ').toLowerCase();
      if (q && hay.indexOf(q) === -1) return;
      if (!groups[t.group]) { groups[t.group] = []; order.push(t.group); }
      groups[t.group].push(t);
    });
    if (!order.length) {
      el.targetList.innerHTML = '<div class="option-empty">没有匹配的选项，试试其他关键词。</div>';
      return;
    }
    var html = '';
    order.forEach(function (g) {
      html += '<div class="option-group">' + esc(g) + '</div>';
      groups[g].forEach(function (t) {
        var sel = t.key === state.target ? ' aria-selected="true"' : '';
        html += '<button type="button" class="option" role="option"' + sel + ' data-target="' + esc(t.key) + '">' +
          '<span class="opt-main"><span>' + esc(t.label) + '</span>' +
          '<span class="opt-desc">' + esc(t.description) + '</span></span></button>';
      });
    });
    el.targetList.innerHTML = html;
  }

  function renderPresets() {
    var q = (el.presetSearch.value || '').trim().toLowerCase();
    var groups = {};
    var order = [];
    state.presets.forEach(function (p) {
      var hay = [p.name, p.description, p.keywords, p.group, (p.tags || []).join(' ')].join(' ').toLowerCase();
      if (q && hay.indexOf(q) === -1) return;
      if (!groups[p.group]) { groups[p.group] = []; order.push(p.group); }
      groups[p.group].push(p);
    });
    if (!order.length) {
      el.presetList.innerHTML = '<div class="option-empty">没有匹配的选项，试试其他关键词。</div>';
      return;
    }
    var html = '';
    order.forEach(function (g) {
      html += '<div class="option-group">' + esc(g) + '</div>';
      groups[g].forEach(function (p) {
        var sel = p.key === state.preset ? ' aria-selected="true"' : '';
        html += '<button type="button" class="option" role="option"' + sel + ' data-preset="' + esc(p.key) + '">' +
          '<span class="opt-main"><span>' + esc(p.name) + '</span>' +
          '<span class="opt-desc">' + esc(p.description) + '</span></span></button>';
      });
    });
    el.presetList.innerHTML = html;
  }

  function renderOptions() {
    el.options.innerHTML = OPTIONS.map(function (o) {
      var checked = state.options[o.key] ? ' checked' : '';
      return '<label class="chip"><input type="checkbox" data-opt="' + o.key + '"' + checked + ' />' +
        '<span class="dot"></span>' + esc(o.label) + '</label>';
    }).join('');
  }

  function renderHardening() {
    if (!el.hardening) return;
    el.hardening.innerHTML = HARDENING.map(function (h) {
      var checked = state.hardening[h.key] ? ' checked' : '';
      return '<label class="chip"><input type="checkbox" data-hard="' + h.key + '"' + checked + ' />' +
        '<span class="dot"></span>' + esc(h.label) + '</label>';
    }).join('');
  }

  // Windows 没有国旗 emoji 字体，统一用「名称 + 代码」保证所有平台都能看清
  function regionLabel(code) {
    var r = state.regions.filter(function (x) { return x.code === code; })[0];
    return r ? r.name + ' ' + r.code.toUpperCase() : code.toUpperCase();
  }

  function serviceById(id) {
    return state.serviceDefs.filter(function (s) { return s.id === id; })[0];
  }

  function egressLabel(val) {
    if (!val) return '自动（按地区优先级）';
    if (val === 'direct') return '直连';
    return regionLabel(val);
  }

  // 自绘下拉：原生 select 无法稳定控制禁用项颜色，这里保证禁选地区以红字留在列表内。
  function serviceMenu(s, st) {
    var supported = s.supported || [];
    var val = st.egress || '';
    var html = '<div class="select-menu" data-svc-menu="' + s.id + '" role="listbox" hidden>';
    html += '<button type="button" class="opt' + (val === '' ? ' active' : '') + '" data-pick="' + s.id + '" data-value="">自动（按地区优先级）</button>';
    state.regions.forEach(function (r) {
      // 不支持的地区仍然展示，但标成红色禁选（平台官方规则决定）
      var banned = supported.length > 0 && supported.indexOf(r.code) === -1;
      html += '<button type="button" class="opt' + (banned ? ' banned' : '') + (val === r.code ? ' active' : '') + '"' +
        ' data-pick="' + s.id + '" data-value="' + r.code + '"' +
        (banned ? ' disabled aria-disabled="true"' : '') + '>' +
        (banned ? '⛔ ' : '') + esc(r.name) + ' <span class="r-code">' + r.code.toUpperCase() + '</span>' + (banned ? '（禁选）' : '') + '</button>';
    });
    html += '<button type="button" class="opt' + (val === 'direct' ? ' active' : '') + '" data-pick="' + s.id + '" data-value="direct">直连</button>';
    html += '</div>';
    return html;
  }

  function serviceRow(id) {
    var s = serviceById(id);
    if (!s) return '';
    var st = state.services[s.id] || { on: false, egress: '' };
    var supported = s.supported || [];
    // 历史状态里如果存了该服务的禁选地区，直接回退到自动
    if (st.egress && st.egress !== 'direct' && supported.length > 0 && supported.indexOf(st.egress) === -1) {
      st.egress = '';
      state.services[s.id] = st;
    }
    return '<div class="service-row' + (st.on ? '' : ' off') + '">' +
      '<input type="checkbox" data-svc-on="' + s.id + '"' + (st.on ? ' checked' : '') + ' />' +
      '<span class="svc-name">' + esc(s.emoji) + ' ' + esc(s.name) + '</span>' +
      '<div class="select-wrap">' +
      '<button type="button" class="select-btn" data-svc-pick="' + s.id + '" aria-haspopup="listbox" aria-expanded="false">' +
      '<span data-svc-label="' + s.id + '">' + esc(egressLabel(st.egress || '')) + '</span><span class="caret">▾</span></button>' +
      serviceMenu(s, st) +
      '</div>' +
      '</div>';
  }

  function closeMenus() {
    if (!el.serviceTable) return;
    el.serviceTable.querySelectorAll('[data-svc-menu]').forEach(function (m) { m.hidden = true; });
    el.serviceTable.querySelectorAll('[data-svc-pick]').forEach(function (b) { b.setAttribute('aria-expanded', 'false'); });
  }

  function activeCategory() {
    if (!state.categories.length) return null;
    var hit = state.categories.filter(function (c) { return c.name === state.serviceTab; })[0];
    return hit || state.categories[0];
  }

  function renderServiceTabs(active) {
    if (!el.serviceTabs) return;
    if (!state.categories.length) {
      el.serviceTabs.innerHTML = '';
      el.serviceTabs.hidden = true;
      return;
    }
    el.serviceTabs.hidden = false;
    el.serviceTabs.innerHTML = state.categories.map(function (cat) {
      var on = !!active && cat.name === active.name;
      return '<button type="button" class="svc-tab' + (on ? ' active' : '') + '" role="tab"' +
        ' aria-selected="' + (on ? 'true' : 'false') + '" data-svc-tab="' + esc(cat.name) + '">' +
        esc(cat.name) + '</button>';
    }).join('');
  }

  // 只渲染当前一级分类；切换选项卡不碰 state.services，勾选/出口选择全部保留。
  function renderServices() {
    if (!el.serviceTable) return;
    if (!state.serviceDefs.length) {
      el.serviceTable.innerHTML = '<div class="hint">服务清单加载中…</div>';
      return;
    }
    // 没有分类信息时退回平铺
    if (!state.categories || !state.categories.length) {
      renderServiceTabs(null);
      el.serviceTable.innerHTML = state.serviceDefs.map(function (s) { return serviceRow(s.id); }).join('');
      return;
    }
    var cat = activeCategory();
    state.serviceTab = cat.name;
    renderServiceTabs(cat);
    var html = '<div class="svc-cat">' + esc(cat.name) + '</div>';
    cat.subs.forEach(function (sub) {
      // 二级小类与一级同名时（即时通讯）不重复渲染标题
      if (sub.name !== cat.name) {
        html += '<div class="svc-sub">' + esc(sub.name) + '</div>';
      }
      sub.services.forEach(function (id) {
        html += serviceRow(id);
      });
    });
    el.serviceTable.innerHTML = html;
  }

  // ---------- 可达性测试 ----------

  function initReachTargets() {
    state.serviceDefs.forEach(function (s) {
      if (!s.probe) return;
      if (typeof state.reach[s.id] !== 'boolean') {
        state.reach[s.id] = !!(state.services[s.id] && state.services[s.id].on);
      }
    });
  }

  function renderReachTargets() {
    if (!el.reachTargets) return;
    var list = state.serviceDefs.filter(function (s) { return !!s.probe; });
    if (!list.length) {
      el.reachTargets.innerHTML = '<span class="hint">探测目标加载中…</span>';
      return;
    }
    el.reachTargets.innerHTML = list.map(function (s) {
      var on = !!state.reach[s.id];
      return '<label class="chip"><input type="checkbox" data-reach="' + s.id + '"' + (on ? ' checked' : '') + ' />' +
        '<span class="dot"></span>' + esc(s.name) + '</label>';
    }).join('');
  }

  function reachPill(r) {
    if (!r.ok) return { cls: 'bad', text: r.error || '失败' };
    if (r.status < 400) return { cls: 'ok', text: r.status + ' 可达' };
    if (r.status < 500) return { cls: 'warn', text: r.status + ' 被拒绝' };
    return { cls: 'warn', text: r.status + ' 异常' };
  }

  function renderReachResults(resp) {
    if (!el.reachResults) return;
    var rows = (resp && resp.results) || [];
    var mode = resp && resp.direct ? '直连' : '经 ' + esc(resp && resp.proxy ? resp.proxy : '代理');
    var html = '<div class="reach-head">' + rows.length + ' 个目标 · ' + mode + '</div>';
    html += rows.map(function (r) {
      var p = reachPill(r);
      var host = '';
      try { host = new URL(r.url).host; } catch (e) { host = r.url; }
      return '<div class="reach-row">' +
        '<span class="reach-name">' + esc(r.name || r.id) + '<span class="reach-host">' + esc(host) + '</span></span>' +
        '<span class="reach-pill ' + p.cls + '">' + esc(p.text) + '</span>' +
        '<span class="reach-ms">' + (r.ok ? r.ms + 'ms' : '—') + '</span>' +
        '</div>';
    }).join('');
    el.reachResults.innerHTML = html;
    el.reachResults.hidden = false;
  }

  function runReach() {
    var ids = Object.keys(state.reach).filter(function (id) { return state.reach[id]; });
    if (!ids.length) {
      el.reachHint.textContent = '至少选择一个探测目标';
      return;
    }
    el.runReach.disabled = true;
    el.reachHint.textContent = '探测中…（最多 20 秒）';
    fetch('/api/reach', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ proxy: (el.reachProxy.value || '').trim(), ids: ids, timeout: 10 })
    }).then(function (r) {
      return r.json().then(function (d) {
        if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
        return d;
      });
    }).then(function (d) {
      renderReachResults(d);
      el.reachHint.textContent = '完成';
    }).catch(function (e) {
      el.reachHint.textContent = '失败：' + ((e && e.message) || e);
    }).finally(function () {
      el.runReach.disabled = false;
    });
  }

  function renderDoctor(rep) {
    if (!el.doctorBox) return;
    if (!rep || !rep.checks) {
      el.doctorBox.hidden = true;
      return;
    }
    var area = '';
    var html = '';
    var sym = { ok: '✓', warn: '!', fail: '✗', skip: '-' };
    rep.checks.forEach(function (c) {
      if (c.area !== area) {
        area = c.area;
        html += '<div class="doctor-area">' + esc(area) + '</div>';
      }
      html += '<div class="doctor-line ' + esc(c.status) + '">' +
        '<span class="st">' + (sym[c.status] || '·') + '</span>' +
        '<span class="nm">' + esc(c.name) + '</span>' +
        '<span class="dt">' + esc(c.detail) + '</span></div>';
    });
    var ok = 0, warn = 0, fail = 0, skip = 0;
    rep.checks.forEach(function (c) {
      if (c.status === 'ok') ok++;
      else if (c.status === 'warn') warn++;
      else if (c.status === 'fail') fail++;
      else skip++;
    });
    html += '<div class="doctor-sum">通过 ' + ok + ' / 关注 ' + warn + ' / 失败 ' + fail + ' / 跳过 ' + skip +
      (fail ? ' — 存在必须修复项' : (warn ? ' — 可用，有需关注项' : ' — 一致')) + '</div>';
    el.doctorBox.innerHTML = html;
    el.doctorBox.hidden = false;
  }

  function renderHelp() {
    var t = state.targets.filter(function (x) { return x.key === state.target; })[0];
    el.targetHelp.textContent = t
      ? (t.config_only ? '完整配置格式，包含分流分组与规则。' : '仅节点格式，不含分流规则；可在客户端内手动配置规则。')
      : '';
    var p = state.presets.filter(function (x) { return x.key === state.preset; })[0];
    el.presetHelp.textContent = p ? (p.strategy || p.coverage || '') : '使用自定义规则配置。';
  }

  // ---------- 链接生成 ----------

  function normalizedBackend() {
    var raw = (state.backend || '').trim();
    if (!raw) return location.origin + '/sub';
    try {
      var u = new URL(raw);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return location.origin + '/sub';
      if (!/\/sub\/?$/.test(u.pathname)) {
        u.pathname = u.pathname.replace(/\/$/, '') + '/sub';
      }
      u.search = '';
      u.hash = '';
      return u.origin + u.pathname;
    } catch (e) {
      return location.origin + '/sub';
    }
  }

  function buildParams() {
    var srcs = splitSources(state.source);
    if (!srcs.length) return null;
    var p = new URLSearchParams();
    p.set('target', state.target);
    p.set('url', srcs.join('|'));
    var cfg = (state.customConfig || '').trim() || state.preset;
    if (cfg) p.set('config', cfg);
    if ((state.include || '').trim()) p.set('include', state.include.trim());
    if ((state.exclude || '').trim()) p.set('exclude', state.exclude.trim());
    if ((state.rename || '').trim()) p.set('rename', state.rename.trim());
    if ((state.filename || '').trim()) p.set('filename', state.filename.trim());
    if ((state.healthcheck || '').trim()) p.set('healthcheck', state.healthcheck.trim());
    OPTIONS.forEach(function (o) {
      if (state.options[o.key]) p.set(o.key, 'true');
    });
    // 安全与一致性：显式传 1/0，避免默认值把用户手动关闭覆盖掉
    HARDENING.forEach(function (h) {
      p.set(h.key, state.hardening[h.key] ? '1' : '0');
    });
    // 服务出口矩阵
    var enabled = [];
    state.serviceDefs.forEach(function (s) {
      if (state.services[s.id] && state.services[s.id].on) enabled.push(s.id);
    });
    p.set('services', enabled.length ? enabled.join(',') : 'off');
    state.serviceDefs.forEach(function (s) {
      var st = state.services[s.id];
      if (st && st.on && st.egress) p.set('egress.' + s.id, st.egress);
    });
    return p;
  }

  function buildLink() {
    var p = buildParams();
    if (!p) return '';
    return normalizedBackend() + '?' + p.toString();
  }

  function refreshLink() {
    var link = buildLink();
    el.link.value = link;
    el.linkBytes.textContent = link ? new Blob([link]).size.toLocaleString() + ' 字节' : '';
    el.sourceCount.textContent = splitSources(state.source).length + ' 个来源';
    saveState();
  }

  // ---------- 本地持久化 ----------

  function saveState() {
    try {
      var dump = {
        source: state.source, target: state.target, preset: state.preset,
        backend: state.backend, customConfig: state.customConfig,
        include: state.include, exclude: state.exclude, rename: state.rename,
        filename: state.filename, healthcheck: state.healthcheck, options: state.options,
        hardening: state.hardening, services: state.services
      };
      localStorage.setItem('subclean-form', JSON.stringify(dump));
    } catch (e) { /* 忽略 */ }
  }

  function restoreState() {
    try {
      var raw = localStorage.getItem('subclean-form');
      if (!raw) return;
      var d = JSON.parse(raw);
      ['source', 'target', 'preset', 'backend', 'customConfig', 'include', 'exclude', 'rename', 'filename', 'healthcheck'].forEach(function (k) {
        if (typeof d[k] === 'string') state[k] = d[k];
      });
      if (d.options) {
        OPTIONS.forEach(function (o) {
          if (typeof d.options[o.key] === 'boolean') state.options[o.key] = d.options[o.key];
        });
      }
      if (d.hardening) {
        HARDENING.forEach(function (h) {
          if (typeof d.hardening[h.key] === 'boolean') state.hardening[h.key] = d.hardening[h.key];
        });
      }
      if (d.services) {
        Object.keys(d.services).forEach(function (id) {
          var v = d.services[id];
          if (v && typeof v === 'object') {
            state.services[id] = { on: !!v.on, egress: String(v.egress || '') };
          }
        });
      }
    } catch (e) { /* 忽略 */ }
  }

  function syncInputs() {
    el.source.value = state.source;
    el.include.value = state.include;
    el.exclude.value = state.exclude;
    el.rename.value = state.rename;
    el.filename.value = state.filename;
    el.healthcheck.value = state.healthcheck;
    el.backend.value = state.backend;
    el.customConfig.value = state.customConfig;
  }

  // ---------- 预览 ----------

  function renderStats(stats) {
    if (!stats) { el.stats.hidden = true; return; }
    var items = [
      ['来源', stats.sources],
      ['解析', stats.parsed],
      ['去重', stats.clean ? stats.clean.deduped : 0],
      ['排除', stats.clean ? stats.clean.dropped_exclude : 0],
      ['最终', stats.final],
      ['耗时', (stats.ms || 0) + 'ms']
    ];
    el.stats.innerHTML = items.map(function (kv) {
      return '<div class="stat"><span class="k">' + esc(kv[0]) + '</span><span class="v">' + esc(kv[1]) + '</span></div>';
    }).join('');
    el.stats.hidden = false;
  }

  function preview() {
    var p = buildParams();
    if (!p) { setStatus('请先添加订阅链接，或点击「试用示例」。', 'error'); return; }
    var local = !(state.backend || '').trim();
    var url = local ? '/api/convert' : buildLink();

    el.preview.disabled = true;
    setStatus('后端正在处理订阅与分流规则…');

    var started = Date.now();
    var init = { method: local ? 'POST' : 'GET', signal: AbortSignal.timeout(90000) };
    if (local) {
      init.headers = { 'content-type': 'application/json' };
      init.body = JSON.stringify(Object.fromEntries(p));
    }
    fetch(url, init).then(function (res) {
      return res.text().then(function (text) {
        if (!res.ok) {
          var msg = text;
          try { msg = JSON.parse(text).error || text; } catch (e) { /* 原文 */ }
          throw new Error(msg || ('HTTP ' + res.status));
        }
        if (!text.trim()) throw new Error('未返回可用节点，请检查源协议与客户端是否兼容。');
        var stats = null;
        try { stats = JSON.parse(res.headers.get('x-subclean-stats') || 'null'); } catch (e) { /* 忽略 */ }
        if (stats) stats.ms = Date.now() - started;
        var warn = b64decode(res.headers.get('x-subclean-warnings') || '');
        var stale = res.headers.get('x-subclean-rule-cache') === 'stale';
        var size = new Blob([text]).size.toLocaleString();
        setStatus('转换成功，已收到 ' + size + ' 字节配置。' +
          (stale ? '在线规则暂时无法更新，已使用缓存。' : '') +
          (warn ? ' ' + warn : ''), 'ok');
        renderStats(stats);
        state.lastConfig = text;
        el.previewBox.textContent = text.length > 200000 ? text.slice(0, 200000) + '\n…（预览截断，完整配置请用订阅链接）' : text;
      });
    }).catch(function (err) {
      var msg = err && (err.name === 'TimeoutError' || err.name === 'AbortError')
        ? '请求超时，请检查订阅服务和规则地址。'
        : (err && err.message) || '请求失败。';
      setStatus(msg, 'error');
      el.previewBox.textContent = msg + '\n\n检查设置后，点击「预览转换」重试。';
      renderStats(null);
    }).finally(function () {
      el.preview.disabled = false;
    });
  }

  // ---------- 短链 / 导入 ----------

  function shorten() {
    var link = buildLink();
    if (!link) { setStatus('先生成订阅链接。', 'error'); return; }
    if ((state.backend || '').trim()) { setStatus('自定义后端不支持创建本站短链。', 'error'); return; }
    el.shorten.disabled = true;
    setStatus('正在创建短链…');
    fetch('/api/shorten', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: link })
    }).then(function (r) {
      return r.json().then(function (d) {
        if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
        return d;
      });
    }).then(function (d) {
      el.shortBox.hidden = false;
      el.shortUrl.value = d.url;
      setStatus('短链已生成并保存，可直接添加到客户端。', 'ok');
    }).catch(function (e) {
      setStatus(e.message || '短链生成失败。', 'error');
    }).finally(function () {
      el.shorten.disabled = false;
    });
  }

  // ---------- 环境自检 ----------

  function runDoctor() {
    if (!state.lastConfig) {
      setStatus('先点「预览转换」生成配置，再自检。', 'error');
      el.preview.scrollIntoView({ block: 'center' });
      return;
    }
    var expect = '';
    var claude = state.services['claude'];
    if (claude && claude.on && claude.egress && claude.egress !== 'direct') {
      expect = claude.egress;
    }
    el.runDoctor.disabled = true;
    el.doctorHint.textContent = '检查中…';
    fetch('/api/doctor', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ config: state.lastConfig, expect: expect })
    }).then(function (r) { return r.json(); }).then(function (rep) {
      renderDoctor(rep);
      el.doctorHint.textContent = '配置 + 本机检查完成';
    }).catch(function (e) {
      setStatus('自检失败：' + ((e && e.message) || e), 'error');
      el.doctorHint.textContent = '';
    }).finally(function () {
      el.runDoctor.disabled = false;
    });
  }

  function oneClickImport() {
    var link = buildLink();
    if (!link) { setStatus('先生成订阅链接。', 'error'); return; }
    var t = state.targets.filter(function (x) { return x.key === state.target; })[0];
    if (!t || !t.import_prefix) { setStatus('当前格式不支持一键导入，请复制链接后手动添加。', 'error'); return; }
    var target = t.import_prefix + encodeURIComponent(link);
    setStatus('正在尝试打开 ' + (t.import_label || '客户端') + '，若未打开请复制链接手动添加。');
    try { window.location.href = target; } catch (e) { setStatus('浏览器未能打开客户端，请复制链接后手动添加。', 'error'); }
  }

  function copyText(text, okMsg) {
    if (!text) { setStatus('没有可复制的内容。', 'error'); return; }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        setStatus(okMsg || '已复制到剪贴板。', 'ok');
      }).catch(function () {
        fallbackCopy(text);
      });
    } else {
      fallbackCopy(text);
    }
  }

  function fallbackCopy(text) {
    try {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      setStatus('已复制到剪贴板。', 'ok');
    } catch (e) {
      setStatus('浏览器未允许自动复制，请手动选择文本复制。', 'error');
    }
  }

  // ---------- 上传配置 ----------

  function uploadConfig(file) {
    if (!file) return;
    if (file.size > 512 * 1024) { setStatus('规则配置不能超过 512 KB。', 'error'); return; }
    var reader = new FileReader();
    reader.onload = function () {
      fetch('/api/config', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ content: String(reader.result || '') })
      }).then(function (r) {
        return r.json().then(function (d) {
          if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
          return d;
        });
      }).then(function (d) {
        state.customConfig = d.url;
        el.customConfig.value = d.url;
        el.uploadResult.textContent = '已上传：' + d.url;
        refreshLink();
        setStatus('规则配置已上传，将覆盖所选方案。', 'ok');
      }).catch(function (e) {
        setStatus(e.message || '上传失败。', 'error');
      });
    };
    reader.readAsText(file, 'utf-8');
  }

  // ---------- 事件 ----------

  function bind() {
    el.source.addEventListener('input', function () { state.source = el.source.value; refreshLink(); });
    el.include.addEventListener('input', function () { state.include = el.include.value; refreshLink(); });
    el.exclude.addEventListener('input', function () { state.exclude = el.exclude.value; refreshLink(); });
    el.rename.addEventListener('input', function () { state.rename = el.rename.value; refreshLink(); });
    el.filename.addEventListener('input', function () { state.filename = el.filename.value; refreshLink(); });
    el.healthcheck.addEventListener('input', function () { state.healthcheck = el.healthcheck.value; refreshLink(); });
    el.backend.addEventListener('input', function () { state.backend = el.backend.value; refreshLink(); });
    el.customConfig.addEventListener('input', function () { state.customConfig = el.customConfig.value; refreshLink(); });

    el.targetSearch.addEventListener('input', renderTargets);
    el.presetSearch.addEventListener('input', renderPresets);

    el.targetList.addEventListener('click', function (e) {
      var btn = e.target.closest('[data-target]');
      if (!btn) return;
      state.target = btn.getAttribute('data-target');
      renderTargets();
      renderHelp();
      refreshLink();
    });

    el.presetList.addEventListener('click', function (e) {
      var btn = e.target.closest('[data-preset]');
      if (!btn) return;
      state.preset = btn.getAttribute('data-preset');
      renderPresets();
      renderHelp();
      refreshLink();
    });

    el.options.addEventListener('change', function (e) {
      var input = e.target.closest('[data-opt]');
      if (!input) return;
      state.options[input.getAttribute('data-opt')] = input.checked;
      refreshLink();
    });

    el.hardening.addEventListener('change', function (e) {
      var input = e.target.closest('[data-hard]');
      if (!input) return;
      state.hardening[input.getAttribute('data-hard')] = input.checked;
      refreshLink();
    });

    el.serviceTable.addEventListener('change', function (e) {
      var on = e.target.closest('[data-svc-on]');
      if (!on) return;
      var id = on.getAttribute('data-svc-on');
      state.services[id] = state.services[id] || { on: false, egress: '' };
      state.services[id].on = on.checked;
      on.closest('.service-row').classList.toggle('off', !on.checked);
      refreshLink();
    });

    el.serviceTable.addEventListener('click', function (e) {
      // 打开/关闭自绘下拉
      var pick = e.target.closest('[data-svc-pick]');
      if (pick) {
        e.stopPropagation();
        var id = pick.getAttribute('data-svc-pick');
        var menu = el.serviceTable.querySelector('[data-svc-menu="' + id + '"]');
        var wasOpen = menu && !menu.hidden;
        closeMenus();
        if (menu && !wasOpen) {
          menu.hidden = false;
          pick.setAttribute('aria-expanded', 'true');
        }
        return;
      }
      // 选项
      var opt = e.target.closest('[data-pick]');
      if (!opt || opt.disabled) return;
      var sid = opt.getAttribute('data-pick');
      var val = opt.getAttribute('data-value');
      state.services[sid] = state.services[sid] || { on: true, egress: '' };
      state.services[sid].egress = val;
      var label = el.serviceTable.querySelector('[data-svc-label="' + sid + '"]');
      if (label) label.textContent = egressLabel(val);
      closeMenus();
      refreshLink();
    });

    document.addEventListener('click', function (e) {
      if (!e.target.closest('.select-wrap')) closeMenus();
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') closeMenus();
    });

    el.runDoctor.addEventListener('click', runDoctor);
    // 服务分类选项卡
    if (el.serviceTabs) {
      el.serviceTabs.addEventListener('click', function (e) {
        var btn = e.target.closest('[data-svc-tab]');
        if (!btn) return;
        state.serviceTab = btn.getAttribute('data-svc-tab');
        renderServices();
      });
    }

    // 选项卡
    var tabs = el.security.querySelectorAll('.tabs .tab');
    Array.prototype.forEach.call(tabs, function (btn) {
      btn.addEventListener('click', function () {
        var name = btn.getAttribute('data-tab');
        Array.prototype.forEach.call(tabs, function (b) {
          var on = b === btn;
          b.classList.toggle('active', on);
          b.setAttribute('aria-selected', on ? 'true' : 'false');
        });
        Array.prototype.forEach.call(el.security.querySelectorAll('.tab-panel'), function (p) {
          p.hidden = p.getAttribute('data-panel') !== name;
        });
      });
    });

    el.reachTargets.addEventListener('change', function (e) {
      var input = e.target.closest('[data-reach]');
      if (!input) return;
      state.reach[input.getAttribute('data-reach')] = input.checked;
    });
    el.runReach.addEventListener('click', runReach);
    el.reachAll.addEventListener('click', function () {
      state.serviceDefs.forEach(function (s) { if (s.probe) state.reach[s.id] = true; });
      renderReachTargets();
    });
    el.reachNone.addEventListener('click', function () {
      state.serviceDefs.forEach(function (s) { if (s.probe) state.reach[s.id] = false; });
      renderReachTargets();
    });

    el.pickFile.addEventListener('click', function () { el.file.click(); });
    el.file.addEventListener('change', function () {
      var f = el.file.files && el.file.files[0];
      if (!f) return;
      var reader = new FileReader();
      reader.onload = function () {
        state.source = String(reader.result || '').trim();
        el.source.value = state.source;
        refreshLink();
        setStatus('已导入文件：' + f.name, 'ok');
      };
      reader.readAsText(f, 'utf-8');
      el.file.value = '';
    });

    el.demo.addEventListener('click', function () {
      state.source = DEMO;
      state.target = 'clash-verge';
      el.source.value = DEMO;
      renderTargets();
      refreshLink();
      setStatus('已填入两个演示节点，可预览配置。', 'ok');
    });

    el.clear.addEventListener('click', function () {
      state.source = '';
      el.source.value = '';
      el.previewBox.textContent = '转换完成后，配置会显示在这里。';
      el.shortBox.hidden = true;
      renderStats(null);
      refreshLink();
      setStatus('已清空当前表单。');
    });

    el.preview.addEventListener('click', preview);
    el.copyLink.addEventListener('click', function () { copyText(el.link.value, '订阅链接已复制。'); });
    el.shorten.addEventListener('click', shorten);
    el.import.addEventListener('click', oneClickImport);
    el.copyShort.addEventListener('click', function () { copyText(el.shortUrl.value, '短链已复制。'); });

    el.uploadConfig.addEventListener('click', function () { el.configFile.click(); });
    el.configFile.addEventListener('change', function () {
      var f = el.configFile.files && el.configFile.files[0];
      if (f) uploadConfig(f);
      el.configFile.value = '';
    });

    el.toggleAdvanced.addEventListener('click', function () {
      var hidden = el.advanced.hidden;
      el.advanced.hidden = !hidden;
      el.toggleAdvanced.textContent = hidden ? '收起' : '展开';
      el.toggleAdvanced.setAttribute('aria-expanded', hidden ? 'true' : 'false');
    });

    el.toggleSecurity.addEventListener('click', function () {
      var hidden = el.security.hidden;
      el.security.hidden = !hidden;
      el.toggleSecurity.textContent = hidden ? '收起' : '展开';
      el.toggleSecurity.setAttribute('aria-expanded', hidden ? 'true' : 'false');
    });

    el.themeToggle.addEventListener('click', function () {
      var cur = document.documentElement.getAttribute('data-theme');
      var next = cur === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      try { localStorage.setItem('subclean-theme', next); } catch (e) { /* 忽略 */ }
    });
  }

  // ---------- 启动 ----------

  document.addEventListener('DOMContentLoaded', function () {
    cacheEls();
    restoreState();
    syncInputs();
    renderOptions();
    renderHardening();
    renderServices();
    renderReachTargets();
    bind();
    loadMeta();
    refreshLink();
    renderHelp();
  });
})();
