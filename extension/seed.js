// Session Injector - document_start storage seed.
// Some providers keep auth/session hints in localStorage/sessionStorage in
// addition to cookies (Proton requires localStorage "ps-1"). The dashboard
// sends a storage snapshot with the cookie payload; write it before the
// provider app boots so the transferred tab signs in instead of landing on
// the login page.
(function () {
  try {
    if (!chrome || !chrome.storage || !chrome.storage.local) return;
    chrome.storage.local.get(['storageSeed'], function (d) {
      var seed = d && d.storageSeed;
      if (!seed) return;
      try {
        if (seed.ts && Date.now() - seed.ts > 180000) {
          chrome.storage.local.remove('storageSeed');
          return;
        }
      } catch (e) { }
      var here = '';
      try { here = location.origin; } catch (e) { }
      var host = '';
      try { host = location.hostname; } catch (e) { }
      if (!(seed.origin && here === seed.origin) && !(seed.host && host === seed.host)) return;
      try {
        var ls = seed.ls || {};
        for (var k in ls) {
          if (Object.prototype.hasOwnProperty.call(ls, k)) {
            try { localStorage.setItem(k, ls[k]); } catch (e) { }
          }
        }
      } catch (e) { }
      try {
        var ss = seed.ss || {};
        for (var k2 in ss) {
          if (Object.prototype.hasOwnProperty.call(ss, k2)) {
            try { sessionStorage.setItem(k2, ss[k2]); } catch (e) { }
          }
        }
      } catch (e) { }
      try { chrome.storage.local.remove('storageSeed'); } catch (e) { }
    });
  } catch (e) { }
})();
