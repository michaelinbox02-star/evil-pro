'use strict';
/* session-card boot - kept out of the HTML because MV3 pages block inline JS. */
function esc(v) {
  return String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}
function fmt(ts) {
  if (!ts) return '-';
  var d = Date.now() - ts;
  if (d < 60000) return 'just now';
  if (d < 3600000) return Math.round(d / 60000) + ' min ago';
  if (d < 86400000) return Math.round(d / 3600000) + ' h ago';
  return new Date(ts).toLocaleString();
}
function row(k, v) { return '<span class="k">' + esc(k) + '</span><span class="v">' + esc(v || '-') + '</span>'; }
function paint() {
  chrome.storage.local.get(['active'], function (d) {
    var a = d.active;
    if (!a) {
      document.title = 'No session';
      document.getElementById('tag').textContent = 'idle';
      document.getElementById('tag').className = 'tag badge mut';
      document.getElementById('title').textContent = 'This window';
      document.getElementById('sub').textContent = 'no session loaded yet';
      document.getElementById('who').textContent = '-';
      document.getElementById('kv').innerHTML = '';
      document.getElementById('note').textContent = '';
      return;
    }
    var incognito = a.where === 'incognito';
    var label = a.name || a.username || ('session ' + a.id);
    document.title = label;
    var tag = document.getElementById('tag');
    tag.textContent = incognito ? 'incognito jar' : a.where === 'here' ? 'your profile' : 'your profile';
    tag.className = 'tag ' + (incognito ? 'badge acc' : 'badge mut');
    document.getElementById('title').textContent = a.name ? 'Browsing as (named)' : 'Browsing as';
    document.getElementById('sub').textContent = incognito
      ? 'cookies live in this window only'
      : 'cookies were written into your normal profile';
    document.getElementById('who').textContent = a.username || ('(' + (a.phishlet || 'unknown') + ')');
    document.getElementById('kv').innerHTML =
      row('Window', label) + row('Session', '#' + a.id) + row('Phishlet', a.phishlet) +
      (a.provider ? row('Provider', a.provider) : '') +
      (a.kind ? row('Kind', a.kind) : '') +
      row('Source IP', a.ip) + row('Cookies', a.count) + row('Captured', fmt(a.at));
    document.getElementById('note').innerHTML = incognito
      ? 'Close this window to throw the session away. Use the popup to rename or clear it.'
      : 'These cookies are in your normal jar, so they replaced whatever you had for the same domains. Use Clear in the popup to remove them.';
  });
}
chrome.storage.onChanged.addListener(function (c, area) { if (area === 'local') paint(); });
paint();
