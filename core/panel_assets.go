package core

import "strings"

const panelFavicon = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#8b7dff"/><stop offset="1" stop-color="#5b8cff"/></linearGradient></defs><rect width="32" height="32" rx="8" fill="#09090b"/><path d="M18 5.5 9.5 18h5.2l-1 8.5L22.5 14h-5.4z" fill="none" stroke="url(#g)" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/></svg>`

// brandMark is the flat monoline bolt used in the sidebar and on the login card.
const brandMark = `<svg class="mark" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M13.4 2.6 6 13.2h4.6L9.4 21.4 17 10.6h-4.6z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"/></svg>`

const panelLoginCSS = `*{box-sizing:border-box;margin:0;padding:0}
:root{--bg:#060607;--panel:#0c0c10;--border:#24242e;--text:#f4f4f6;--muted:#a3a3ae;--dim:#71717d;--accent:#7c6cff;--accent-h:#6957ff;--err:#f87171}
body{font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#060607;color:var(--text);min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;
background-image:radial-gradient(800px 420px at 50% -10%,rgba(124,108,255,.2),transparent 65%),radial-gradient(600px 300px at 90% 110%,rgba(91,140,255,.12),transparent 60%)}
.box{width:360px;max-width:100%;background:linear-gradient(180deg,rgba(255,255,255,.035),transparent 50%),var(--panel);border:1px solid var(--border);border-radius:18px;padding:30px 28px;box-shadow:0 30px 80px rgba(0,0,0,.6),0 1px 0 rgba(255,255,255,.04) inset}
.brand{display:flex;align-items:center;gap:10px;margin-bottom:4px}
.brand svg.mark{width:24px;height:24px;color:#8b7dff;filter:drop-shadow(0 0 12px rgba(124,108,255,.5))}
.brand h1{font-size:15px;font-weight:650;letter-spacing:-.02em}
.sub{color:var(--dim);font-size:12px;margin-bottom:22px}
label{display:block;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--dim);margin:14px 0 6px}
input{width:100%;padding:10px 12px;border-radius:10px;border:1px solid #2c2c37;background:#08080b;color:var(--text);font-size:13.5px;outline:none;transition:border-color .14s,box-shadow .14s}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(124,108,255,.16)}
button{width:100%;margin-top:20px;padding:11px;border:none;border-radius:10px;background:linear-gradient(135deg,#8b7dff,#6957ff 55%,#5b8cff);color:#fff;font-size:13.5px;font-weight:600;cursor:pointer;box-shadow:0 10px 26px rgba(108,92,231,.32);transition:filter .14s}
button:hover{filter:brightness(1.08)}
button:disabled{opacity:.6;filter:none;cursor:default}
.err{margin-top:12px;font-size:12px;color:var(--err);min-height:16px}`

const panelLoginHTMLRaw = `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Sign in · evil-pro dashboard</title>
<link rel="icon" href="/favicon.ico">
<link rel="stylesheet" href="/static/login.css">
</head>
<body>
<form class="box" id="form">
  <div class="brand"><!--mark--><h1>evil-pro dashboard</h1></div>
  <div class="sub">Session capture · cookie takeover</div>
  <label for="u">Username</label>
  <input id="u" name="u" autocomplete="username" autofocus>
  <label for="p">Password</label>
  <input id="p" name="p" type="password" autocomplete="current-password">
  <button id="btn" type="submit">Sign in</button>
  <div class="err" id="err"></div>
</form>
<script>
document.getElementById('form').addEventListener('submit', async function(e){
  e.preventDefault();
  var btn=document.getElementById('btn'),err=document.getElementById('err');
  btn.disabled=true; btn.textContent='Signing in...'; err.textContent='';
  try{
    var r=await fetch('/api/v1/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.getElementById('u').value,password:document.getElementById('p').value})});
    if(r.ok){location.href='/';return;}
    var d=await r.json().catch(function(){return{}});
    err.textContent=d.error||'Invalid credentials';
  }catch(ex){err.textContent='Network error - could not reach the server';}
  btn.disabled=false; btn.textContent='Sign in';
});
</script>
</body></html>`

// panelLoginHTML is the raw login page with the shared brand mark injected.
var panelLoginHTML = strings.Replace(panelLoginHTMLRaw, "<!--mark-->", brandMark, 1)

const panelCSS = `*{box-sizing:border-box;margin:0;padding:0}
:root{
--bg:#060607;--bg2:#0a0a0d;
--surface:#0c0c10;--surface2:#111116;--surface3:#17171d;--surface4:#1e1e26;
--border:#1e1e26;--border2:#2c2c37;
--text:#f4f4f6;--muted:#a3a3ae;--dim:#71717d;
--accent:#7c6cff;--accent2:#5b8cff;--accent-h:#6957ff;--accent-bg:rgba(124,108,255,.12);--accent-bd:rgba(124,108,255,.38);
--ok:#34d399;--ok-bg:rgba(52,211,153,.12);--warn:#f59e0b;--warn-bg:rgba(245,158,11,.13);--err:#f87171;--err-bg:rgba(248,113,113,.12);
--mono:ui-monospace,SFMono-Regular,"SF Mono",Consolas,"Liberation Mono",monospace;--r:8px;--r2:14px;--sb:228px;
--font:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
--grad:linear-gradient(135deg,#8b7dff 0%,#6c5ce7 52%,#5b8cff 100%);
--shadow:0 1px 0 rgba(255,255,255,.03) inset,0 16px 40px rgba(0,0,0,.35);
--glow:0 8px 24px rgba(108,92,231,.28);
color-scheme:dark;
}
[data-theme="light"]{
--bg:#f4f4f7;--bg2:#ececf2;
--surface:#ffffff;--surface2:#ffffff;--surface3:#f5f5f9;--surface4:#ebebf2;
--border:#e5e5ec;--border2:#d5d5df;
--text:#131318;--muted:#5d5d6a;--dim:#8a8a97;
--accent:#6553f5;--accent2:#3f7df6;--accent-h:#5644ee;--accent-bg:rgba(101,83,245,.1);--accent-bd:rgba(101,83,245,.32);
--ok:#059669;--ok-bg:rgba(5,150,105,.1);--warn:#d97706;--warn-bg:rgba(217,119,6,.11);--err:#dc2626;--err-bg:rgba(220,38,38,.09);
--shadow:0 1px 2px rgba(16,16,24,.04),0 10px 28px rgba(16,16,24,.06);
--glow:0 8px 20px rgba(101,83,245,.22);
color-scheme:light;
}
html,body{height:100%}
body{font-family:var(--font);background:var(--bg);color:var(--text);font-size:13px;line-height:1.55;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;
background-image:radial-gradient(1100px 520px at 12% -12%,rgba(124,108,255,.14),transparent 62%),radial-gradient(900px 460px at 96% -8%,rgba(91,140,255,.10),transparent 58%);background-attachment:fixed}
[data-theme="light"] body{background-image:radial-gradient(1100px 520px at 12% -12%,rgba(101,83,245,.09),transparent 62%),radial-gradient(900px 460px at 96% -8%,rgba(63,125,246,.07),transparent 58%)}
a{color:var(--accent);text-decoration:none}
::selection{background:rgba(124,108,255,.32)}
*{scrollbar-width:thin;scrollbar-color:var(--border2) transparent}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-thumb{background:var(--border2);border-radius:99px;border:3px solid transparent;background-clip:padding-box}
::-webkit-scrollbar-thumb:hover{background:var(--dim);border:3px solid transparent;background-clip:padding-box}
svg.ic{width:16px;height:16px;flex-shrink:0;stroke:currentColor;fill:none;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}
#app{display:flex;min-height:100vh}

/* sidebar */
.side{width:var(--sb);flex-shrink:0;background:rgba(11,11,14,.82);backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);border-right:1px solid var(--border);display:flex;flex-direction:column;position:sticky;top:0;height:100vh}
[data-theme="light"] .side{background:rgba(255,255,255,.86)}
.side-head{padding:16px 16px 14px;display:flex;align-items:center;gap:10px;border-bottom:1px solid var(--border)}
.side-head svg.mark{width:22px;height:22px;flex-shrink:0;color:var(--accent);filter:drop-shadow(0 0 10px rgba(124,108,255,.45))}
.side-brand{font-size:13.5px;font-weight:650;letter-spacing:-.02em;line-height:1.15}
.side-brand small{display:block;font-size:10.5px;font-weight:500;color:var(--dim);letter-spacing:.06em;text-transform:uppercase;margin-top:1px}
.nav{flex:1;overflow-y:auto;padding:10px 10px 14px}
.nav-group{font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.09em;color:var(--dim);padding:14px 10px 6px}
.nav-item{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:9px;color:var(--muted);cursor:pointer;font-size:13px;font-weight:500;user-select:none;transition:background .14s,color .14s;margin-bottom:2px}
.nav-item:hover{background:var(--surface2);color:var(--text)}
.nav-item.active{background:linear-gradient(90deg,var(--accent-bg),rgba(124,108,255,.04));color:var(--text);font-weight:600;box-shadow:inset 0 0 0 1px var(--accent-bd)}
.nav-item.active .ic{color:var(--accent)}
.nav-item .count{margin-left:auto;font-family:var(--mono);font-size:10.5px;color:var(--dim);background:var(--surface3);padding:1px 7px;border-radius:99px}
.side-foot{padding:11px 14px;border-top:1px solid var(--border);font-size:11px;color:var(--dim);display:flex;align-items:center;justify-content:space-between;gap:8px}
.dot{width:7px;height:7px;border-radius:50%;background:var(--ok);display:inline-block;box-shadow:0 0 0 4px var(--ok-bg);animation:pulse 2.4s ease-in-out infinite}
@keyframes pulse{0%,100%{box-shadow:0 0 0 3px var(--ok-bg)}50%{box-shadow:0 0 0 6px rgba(52,211,153,.04)}}

/* shell */
.main{flex:1;min-width:0;display:flex;flex-direction:column}
.top{display:flex;align-items:center;gap:14px;padding:14px 24px;border-bottom:1px solid var(--border);background:rgba(8,8,11,.72);backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);position:sticky;top:0;z-index:40}
[data-theme="light"] .top{background:rgba(255,255,255,.78)}
.top h2{font-size:16px;font-weight:650;letter-spacing:-.02em;line-height:1.25}
.top .desc{font-size:12px;color:var(--dim);margin-top:2px}
.top-actions{margin-left:auto;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.content{padding:22px 24px 40px;max-width:1640px;width:100%;margin:0 auto}

/* buttons */
.btn{display:inline-flex;align-items:center;justify-content:center;gap:7px;padding:7px 12px;border:1px solid var(--border2);border-radius:9px;background:linear-gradient(180deg,var(--surface3),var(--surface2));color:var(--text);cursor:pointer;font-size:12.5px;font-family:inherit;font-weight:550;letter-spacing:-.01em;white-space:nowrap;transition:background .14s,border-color .14s,box-shadow .14s,transform .06s;box-shadow:0 1px 0 rgba(255,255,255,.03) inset}
.btn:hover{background:var(--surface4);border-color:var(--dim)}
.btn:active{transform:translateY(1px)}
.btn:focus-visible{outline:none;box-shadow:0 0 0 3px var(--accent-bg),0 0 0 1px var(--accent-bd)}
.btn.primary{background:var(--grad);border-color:transparent;color:#fff;box-shadow:var(--glow)}
.btn.primary:hover{filter:brightness(1.08);background:var(--grad);border-color:transparent}
.btn.danger{color:var(--err);border-color:rgba(248,113,113,.28);background:var(--err-bg)}
.btn.danger:hover{background:rgba(248,113,113,.18);border-color:rgba(248,113,113,.45)}
.btn.ok{color:var(--ok);border-color:rgba(52,211,153,.28);background:var(--ok-bg)}
.btn.sm{padding:6px 10px;font-size:12px;border-radius:8px}
.btn.xs{padding:3px 8px;font-size:11px;border-radius:7px}
.btn.icon{padding:7px 8px}
.btn:disabled{opacity:.45;cursor:default;transform:none}

/* surfaces */
.grid{display:grid;gap:16px}
.stats{grid-template-columns:repeat(auto-fit,minmax(180px,1fr))}
.card{background:linear-gradient(180deg,rgba(255,255,255,.025),transparent 55%),var(--surface2);border:1px solid var(--border);border-radius:var(--r2);padding:16px 18px;box-shadow:var(--shadow)}
[data-theme="light"] .card{background:var(--surface2)}
.card.pad0{padding:0;overflow:hidden}
.card-head{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:13px 16px;border-bottom:1px solid var(--border);background:var(--surface2)}
.card-head h3{font-size:13px;font-weight:650;letter-spacing:-.01em;display:flex;align-items:center;gap:7px;flex-wrap:wrap}
.card-body{padding:16px}
.stat-label{font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.09em;color:var(--dim)}
.stat-value{font-size:26px;font-weight:650;font-family:var(--mono);margin-top:5px;letter-spacing:-.03em;line-height:1.1}
.stat-value.ok{color:var(--ok)}.stat-value.warn{color:var(--warn)}.stat-value.accent{color:var(--accent)}
.stat-sub{font-size:11px;color:var(--dim);margin-top:4px}
.statcard{background:linear-gradient(180deg,rgba(255,255,255,.03),transparent 60%),var(--surface2);border:1px solid var(--border);border-radius:var(--r2);padding:15px 16px;display:flex;gap:13px;align-items:flex-start;box-shadow:var(--shadow);transition:border-color .15s,transform .15s}
.statcard:hover{border-color:var(--border2);transform:translateY(-1px)}
.statcard .chipico{width:34px;height:34px;border-radius:10px;background:var(--surface4);display:inline-flex;align-items:center;justify-content:center;color:var(--muted);flex-shrink:0;border:1px solid var(--border2)}
.statcard .chipico .ic{width:17px;height:17px}
.statcard.hot .chipico{background:var(--accent-bg);color:var(--accent);border-color:var(--accent-bd)}
.statcard.live .chipico{background:var(--ok-bg);color:var(--ok);border-color:rgba(52,211,153,.25)}
.statcard .sl{font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--dim)}
.statcard .sv{font-family:var(--mono);font-size:23px;font-weight:650;line-height:1.12;margin-top:3px;letter-spacing:-.03em}
.statcard .ss{font-size:11px;color:var(--dim);margin-top:3px}
.two{grid-template-columns:1.5fr 1fr}
@media(max-width:1050px){.two{grid-template-columns:1fr}}

/* tables */
table{width:100%;border-collapse:collapse}
th{text-align:left;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--dim);padding:10px 14px;border-bottom:1px solid var(--border);white-space:nowrap;background:var(--surface2)}
td{padding:10px 14px;border-bottom:1px solid var(--border);vertical-align:middle}
tbody tr:last-child td{border-bottom:none}
tbody tr{transition:background .1s}
tbody tr:hover{background:var(--surface3)}
tbody tr.clickable{cursor:pointer}
.mono{font-family:var(--mono);font-size:11.5px}
.trunc{max-width:230px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:inline-block;vertical-align:middle}
.copy{cursor:pointer;transition:color .12s}.copy:hover{color:var(--accent)}
.chk{width:14px;height:14px;accent-color:var(--accent);cursor:pointer}

/* badges + chips */
.badge{display:inline-flex;align-items:center;gap:4px;font-size:10px;font-weight:700;padding:2px 8px;border-radius:99px;text-transform:uppercase;letter-spacing:.045em;line-height:1.5;border:1px solid transparent;white-space:nowrap}
.badge.ok{background:var(--ok-bg);color:var(--ok);border-color:rgba(52,211,153,.22)}
.badge.warn{background:var(--warn-bg);color:var(--warn);border-color:rgba(245,158,11,.22)}
.badge.err{background:var(--err-bg);color:var(--err);border-color:rgba(248,113,113,.22)}
.badge.mut{background:var(--surface4);color:var(--muted);border-color:var(--border2)}
.badge.acc{background:var(--accent-bg);color:#b7aeff;border-color:var(--accent-bd)}
[data-theme="light"] .badge.acc{color:var(--accent)}

/* forms */
.field{display:flex;flex-direction:column;gap:5px;margin-bottom:14px}
.field label{font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--dim)}
.field .hint{font-size:11px;color:var(--dim)}
.hint{font-size:11.5px;color:var(--dim)}
input,select,textarea{padding:8px 11px;border:1px solid var(--border2);border-radius:9px;background:var(--surface);color:var(--text);font-size:13px;font-family:inherit;outline:none;transition:border-color .14s,box-shadow .14s,background .14s;width:100%}
[data-theme="light"] input,[data-theme="light"] select,[data-theme="light"] textarea{background:#fbfbfd}
input::placeholder,textarea::placeholder{color:var(--dim);opacity:.75}
input:hover,select:hover,textarea:hover{border-color:var(--dim)}
input:focus,select:focus,textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-bg);background:var(--surface)}
select{appearance:none;background-image:linear-gradient(45deg,transparent 50%,var(--dim) 50%),linear-gradient(135deg,var(--dim) 50%,transparent 50%);background-position:calc(100% - 15px) 52%,calc(100% - 10px) 52%;background-size:5px 5px,5px 5px;background-repeat:no-repeat;padding-right:28px}
textarea{font-family:var(--mono);font-size:12px;resize:vertical;line-height:1.5}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:flex-end}
.row>.field{flex:1;min-width:150px}
.switch{display:inline-flex;align-items:center;gap:9px;cursor:pointer;user-select:none;font-size:12.5px}
.switch input{display:none}
.switch .track{width:36px;height:20px;border-radius:99px;background:var(--surface4);border:1px solid var(--border2);position:relative;transition:background .16s,border-color .16s;flex-shrink:0}
.switch .track::after{content:"";position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:var(--dim);transition:transform .16s,background .16s}
.switch input:checked+.track{background:var(--accent);border-color:var(--accent)}
.switch input:checked+.track::after{transform:translateX(16px);background:#fff}
.switch input:focus-visible+.track{box-shadow:0 0 0 3px var(--accent-bg)}

/* toolbar */
.toolbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:14px}
.toolbar .grow{flex:1;min-width:200px}
.bulk{display:flex;align-items:center;gap:9px}
.search{position:relative}
.search input{padding-left:32px}
.search::before{content:"";position:absolute;left:11px;top:50%;width:12px;height:12px;margin-top:-8px;border:1.6px solid var(--dim);border-radius:50%;pointer-events:none}
.search::after{content:"";position:absolute;left:21px;top:50%;width:5px;height:1.6px;margin-top:3px;background:var(--dim);transform:rotate(45deg);pointer-events:none}

/* misc */
.empty{text-align:center;padding:48px 20px;color:var(--dim);font-size:13px}
.empty .big{font-size:26px;opacity:.45;margin-bottom:10px}
.pre,.log{background:#08080b;border:1px solid var(--border);border-radius:10px;padding:12px 14px;font-family:var(--mono);font-size:11.5px;line-height:1.55;white-space:pre-wrap;word-break:break-all;max-height:340px;overflow:auto;color:#cfd2dc}
.kv{display:grid;grid-template-columns:140px 1fr;gap:8px 14px;font-size:12.5px;align-items:baseline}
.kv .k{color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:.05em;font-weight:600}
.kv .v{font-family:var(--mono);word-break:break-all}
.note{background:var(--accent-bg);border:1px solid var(--accent-bd);border-radius:10px;padding:10px 12px;font-size:12.5px}
.note.warn{background:var(--warn-bg);border-color:rgba(245,158,11,.28);color:var(--text)}
.bar{height:6px;border-radius:3px;background:var(--surface4);overflow:hidden}
.bar > span{display:block;height:100%;background:var(--grad)}
.spark{display:flex;align-items:flex-end;gap:3px;height:48px}
.spark .b{flex:1;background:var(--accent);opacity:.7;border-radius:2px 2px 0 0;min-height:2px}
.spark .b:hover{opacity:1}

/* drawer + modal */
.scrim{position:fixed;inset:0;background:rgba(0,0,0,.62);backdrop-filter:blur(4px);-webkit-backdrop-filter:blur(4px);z-index:900;opacity:0;pointer-events:none;transition:opacity .16s}
.scrim.open{opacity:1;pointer-events:auto}
.drawer{position:fixed;top:0;right:0;bottom:0;width:min(560px,94vw);background:var(--surface);border-left:1px solid var(--border2);z-index:950;transform:translateX(101%);transition:transform .2s cubic-bezier(.2,.8,.2,1);display:flex;flex-direction:column;box-shadow:-24px 0 60px rgba(0,0,0,.45)}
.drawer.open{transform:none}
.drawer-head{display:flex;align-items:center;gap:10px;padding:14px 18px;border-bottom:1px solid var(--border);background:var(--surface2)}
.drawer-head h3{font-size:14px;font-weight:650;letter-spacing:-.01em}
.drawer-body{padding:18px;overflow-y:auto;flex:1}
.modal{position:fixed;inset:0;z-index:960;display:none;align-items:center;justify-content:center;padding:20px;background:rgba(0,0,0,.58);backdrop-filter:blur(5px);-webkit-backdrop-filter:blur(5px)}
.modal.open{display:flex}
.modal .box,.modal .modal-box{background:var(--surface);border:1px solid var(--border2);border-radius:16px;width:min(580px,96vw);max-height:90vh;overflow:auto;box-shadow:0 28px 80px rgba(0,0,0,.65);padding:20px 22px;animation:pop .16s ease-out}
.modal .box.wide{width:min(800px,96vw)}
@keyframes pop{from{opacity:0;transform:translateY(8px) scale(.985)}to{opacity:1;transform:none}}
#modalBox .card-head{padding:0 0 12px;margin-bottom:16px;background:transparent;border-bottom:1px solid var(--border)}
#modalBox .card-body{padding:0}

/* toast */
.toast{position:fixed;right:18px;bottom:18px;z-index:2000;display:flex;flex-direction:column;gap:8px;max-width:min(380px,92vw)}
.toast .t{padding:11px 14px;border-radius:10px;font-size:12.5px;font-weight:550;box-shadow:0 18px 40px rgba(0,0,0,.5);border:1px solid var(--border2);background:var(--surface3);color:var(--text);animation:toastin .18s ease-out}
.toast .t.ok{background:#0d2019;color:#a7f3d0;border-color:rgba(52,211,153,.35)}
.toast .t.err{background:#251113;color:#fecaca;border-color:rgba(248,113,113,.4)}
.toast .t.info{background:var(--surface3);color:var(--text)}
@keyframes toastin{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}

.mobile-only{display:none}
@media(max-width:900px){
 .side{position:fixed;z-index:1000;transform:translateX(-101%);transition:transform .2s cubic-bezier(.2,.8,.2,1);box-shadow:24px 0 60px rgba(0,0,0,.45)}
 .side.open{transform:none}
 .mobile-only{display:inline-flex}
 .content{padding:16px 14px 32px}
 .top{padding:12px 16px}
}
@media(max-width:560px){
 .top h2{font-size:15px}.top .desc{display:none}
 .toolbar .grow{min-width:100%}
 th,td{padding:8px 10px}
 .kv{grid-template-columns:110px 1fr}
}
.hide{display:none!important}
.muted{color:var(--muted)}.dim{color:var(--dim)}
.right{text-align:right}.center{text-align:center}
.mt8{margin-top:8px}.mt14{margin-top:14px}.mb8{margin-bottom:8px}.mb14{margin-bottom:14px}
.actions{display:flex;gap:7px;flex-wrap:wrap;align-items:center}`

const panelIndexHTML = `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>evil-pro · dashboard</title>
<link rel="icon" href="/favicon.ico">
<script>try{var t=localStorage.getItem('theme');if(t)document.documentElement.setAttribute('data-theme',t)}catch(e){}</script>
<link rel="stylesheet" href="/static/app.css">
</head>
<body data-app="ctrl-panel">
<div id="app">
  <aside class="side" id="side">
    <div class="side-head">
      <svg class="mark" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M13.4 2.6 6 13.2h4.6L9.4 21.4 17 10.6h-4.6z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"/></svg>
      <div class="side-brand">evil-pro<small>dashboard</small></div>
    </div>
    <nav class="nav" id="nav"></nav>
    <div class="side-foot">
      <span><span class="dot" id="liveDot"></span> <span id="liveText">live</span></span>
      <span id="build"></span>
    </div>
  </aside>

  <div class="main">
    <header class="top">
      <button class="btn icon mobile-only" id="menuBtn" aria-label="Menu">☰</button>
      <div><h2 id="pageTitle">Overview</h2><div class="desc" id="pageDesc"></div></div>
      <div class="top-actions" id="topActions"></div>
    </header>
    <main class="content" id="content"></main>
  </div>
</div>

<div class="scrim" id="scrim"></div>
<aside class="drawer" id="drawer">
  <div class="drawer-head" id="drawerHead"></div>
  <div class="drawer-body" id="drawerBody"></div>
</aside>
<div class="modal" id="modal"><div class="box" id="modalBox"></div></div>
<div class="toast" id="toast"></div>

<script src="/static/app.js"></script>
</body></html>`
