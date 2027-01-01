'use strict';
/* paste.html boot - kept out of the HTML because MV3 pages block inline JS. */
var $ = function (s) { return document.querySelector(s); };
var chosen = '';
var launchStorage = '';

function showErr(m) {
  var el = $('#err');
  if (!m) { el.classList.add('hide'); return; }
  el.classList.remove('hide');
  el.textContent = m;
}

function preview(fill) {
  var text = $('#text').value, url = $('#url').value.trim();
  if (!text.trim()) { $('#preview').textContent = '—'; return; }
  SI.send({ action: 'parse', text: text, targetUrl: url }).then(function (r) {
    if (r.error) { $('#preview').innerHTML = '<span class="badge err">' + SI.esc(r.error) + '</span>'; return; }
    if (fill && !url && r.suggest) {
      $('#url').value = r.suggest;
      var hint = $('#hint');
      hint.textContent = 'Target taken from the cookie domains — change it if you prefer another page.';
      hint.classList.remove('hide');
    }
    $('#preview').innerHTML = '<span class="badge ok">' + r.count + ' cookies</span> <span class="dim">(' + SI.esc(r.format) + ')</span><br>' +
      (r.domains || []).slice(0, 6).map(function (d) { return '<span class="pill">' + SI.esc(d) + '</span>'; }).join('');
  });
}

function go(mode) {
  showErr('');
  var text = $('#text').value;
  if (!text.trim()) { showErr('nothing pasted'); return; }
  SI.toast('working…', 'info');
  SI.send({ action: 'paste', text: text, targetUrl: $('#url').value.trim(), name: $('#name').value.trim(), mode: mode || chosen, provider_storage: launchStorage }).
    then(function (r) {
      if (r.error) { showErr(r.error); SI.toast(r.error, 'err'); return; }
      SI.toast(r.success + ' cookies -> ' + r.where + (r.cleared ? ' (' + r.cleared + ' cleared)' : ''), 'ok');
      $('#preview').innerHTML = '<span class="badge ok">done</span> <span class="dim">' + SI.esc(r.where) + '</span>';
    });
}

document.addEventListener('click', function (e) {
  var m = e.target.closest && e.target.closest('[data-mode]');
  if (m) {
    document.querySelectorAll('[data-mode]').forEach(function (b) { b.classList.remove('primary'); });
    m.classList.add('primary');
    chosen = m.getAttribute('data-mode');
    return;
  }
  var a = e.target.closest && e.target.closest('[data-act]');
  if (!a) return;
  var act = a.getAttribute('data-act');
  if (act === 'go') go();
  if (act === 'parse') preview();
  if (act === 'clear') { $('#text').value = ''; $('#preview').textContent = '—'; showErr(''); }
});
$('#pick').addEventListener('click', function () { $('#file').click(); });
$('#file').addEventListener('change', function () {
  var f = $('#file').files[0];
  if (f) readFile(f);
});
['dragenter', 'dragover'].forEach(function (ev) {
  $('#drop').addEventListener(ev, function (e) { e.preventDefault(); $('#drop').classList.add('over'); });
});
['dragleave', 'drop'].forEach(function (ev) {
  $('#drop').addEventListener(ev, function (e) { e.preventDefault(); $('#drop').classList.remove('over'); });
});
$('#drop').addEventListener('drop', function (e) {
  var f = e.dataTransfer.files[0];
  if (f) readFile(f);
});

function readFile(f) {
  var r = new FileReader();
  r.onload = function () {
    $('#text').value = r.result;
    if (!$('#name').value) $('#name').value = f.name.replace(/\.(json|txt)$/i, '').slice(0, 60);
    preview(true);
  };
  r.readAsText(f);
}

$('#text').addEventListener('input', function () { clearTimeout(window._t); window._t = setTimeout(function () { preview(true); }, 350); });
$('#url').addEventListener('change', preview);

// defaults from settings / a native-host launch / the const prefill
chrome.storage.local.get(['settings', 'pastePrefill'], function (d) {
  var s = d.settings || {};
  if (s.mode) {
    var b = document.querySelector('[data-mode="' + s.mode + '"]');
    if (b) { b.classList.add('primary'); chosen = s.mode; }
  }
  if (d.pastePrefill) {
    if (d.pastePrefill.url) $('#url').value = d.pastePrefill.url;
    if (d.pastePrefill.name) $('#name').value = d.pastePrefill.name;
    if (d.pastePrefill.text) { $('#text').value = d.pastePrefill.text; }
  }

  // Launched by the native host into a brand-new browser profile: the whole
  // session travels in the URL fragment, so seed and go without any typing.
  var h = location.hash.replace(/^#/, '');
  if (h.indexOf('p=') === 0) {
    var payload = null;
    try {
      var s2 = h.slice(2).replace(/-/g, '+').replace(/_/g, '/');
      payload = JSON.parse(decodeURIComponent(escape(atob(s2))));
    } catch (e) { showErr('bad launch payload: ' + e.message); }
    if (payload) {
      if (payload.u) $('#url').value = payload.u;
      if (payload.n) $('#name').value = payload.n;
      if (payload.c) $('#text').value = JSON.stringify(payload.c, null, 1);
      if (payload.s) launchStorage = payload.s;
      $('body').classList.add('launched');
      var tag = document.createElement('div');
      tag.className = 'note';
      tag.style.margin = '0 0 12px';
      tag.innerHTML = '<span>Started in a <b>dedicated profile</b> for <b>' + SI.esc(payload.n || 'this session') + '</b>. Seeding cookies, then opening the target.</span>';
      document.querySelector('.wrap').insertBefore(tag, document.querySelector('.wrap').firstElementChild);
      preview();
      setTimeout(function () { go('here'); }, 150);
      return;
    }
  }
  if (!d.pastePrefill || !d.pastePrefill.text) preview();
  $('#text').focus();
});
