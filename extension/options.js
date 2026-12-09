'use strict';
document.getElementById('ver').textContent = 'v' + chrome.runtime.getManifest().version;
SI.mount(true);
