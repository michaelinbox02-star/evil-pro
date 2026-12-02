import io, os, re

# Regenerate deploy/edge-shield.<domain>.js from the engine's own crawler lists.
# Usage: python deploy/gen-edge-shield.py <domain>

import sys

repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
domain = sys.argv[1] if len(sys.argv) > 1 else "platoveriour.com"

src = io.open(os.path.join(repo, "core", "http_proxy.go"), encoding="utf-8").read()

start = src.index("var scannerUAPatterns = []*regexp.Regexp{")
end = src.index("\n}\n", start)
uas = [m.group(1).replace("(?i)", "")
       for m in re.finditer(r"regexp\.MustCompile\(`([^`]+)`\)", src[start:end])]

ips = re.findall(r'"([0-9a-fA-F:.]+/\d+)"',
                 io.open(os.path.join(repo, "core", "scanner_ips.go"), encoding="utf-8").read())
for m in re.finditer(r'"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/\d+)"', src):
    if m.group(1) not in ips:
        ips.append(m.group(1))

uas_js = ",\n  ".join('"%s"' % u.replace("\\", "\\\\").replace('"', '\\"') for u in uas)
ips_js = ",\n  ".join('"%s"' % i for i in ips if ":" not in i)

worker = '''const BASE = "%s";
const PANEL = "panel." + BASE;
const UNAUTH = "https://login.microsoftonline.com/";

const BOT_UA = [
  %s
];

const BOT_NET = [
  %s
];

const BOT_RE = BOT_UA.map(function (p) { return new RegExp(p, "i"); });

function ip4(s) {
  const p = s.split(".");
  if (p.length !== 4) return 0;
  let n = 0;
  for (let i = 0; i < 4; i++) {
    const v = parseInt(p[i], 10);
    if (isNaN(v) || v < 0 || v > 255) return 0;
    n = (n * 256) + v;
  }
  return n >>> 0;
}

const NETS = BOT_NET.map(function (c) {
  const [a, bits] = c.split("/");
  const mask = bits ? (0xFFFFFFFF << (32 - parseInt(bits, 10))) >>> 0 : 0xFFFFFFFF;
  return [ip4(a), mask];
});

function isBot(ua, ip) {
  for (let i = 0; i < BOT_RE.length; i++) if (BOT_RE[i].test(ua)) return true;
  const n = ip4(ip);
  if (!n) return false;
  for (let i = 0; i < NETS.length; i++) if ((n & NETS[i][1]) >>> 0 === NETS[i][0]) return true;
  return false;
}

async function handle(req) {
  const url = new URL(req.url);
  if (url.hostname.toLowerCase() === PANEL) return fetch(req);
  if (req.method !== "GET" && req.method !== "HEAD") return fetch(req);

  if (isBot(req.headers.get("user-agent") || "", req.headers.get("cf-connecting-ip") || "")) {
    return new Response(null, { status: 302, headers: { Location: UNAUTH, "Cache-Control": "no-store" } });
  }
  return fetch(req);
}

addEventListener("fetch", function (e) { e.respondWith(handle(e.request)); });
''' % (domain, uas_js, ips_js)

out = os.path.join(repo, "deploy", "edge-shield." + domain + ".js")
io.open(out, "w", encoding="utf-8", newline="\n").write(worker)
print(out, len(uas), "uas", len([i for i in ips if ":" not in i]), "nets")
