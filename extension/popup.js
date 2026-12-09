'use strict';
/* Inline scripts are blocked by the MV3 extension-page CSP, so the boot code
   lives here. Kept tiny on purpose: paint, then let refresh() replace it. */
document.getElementById('ver').textContent = 'v' + chrome.runtime.getManifest().version;
SI.mount(false);
