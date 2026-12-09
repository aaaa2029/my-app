// Simple web proxy. Requires Node 18+. Run: node proxy-server.js
// Then open http://localhost:3000
const http = require('http');
const dns = require('dns').promises;
const net = require('net');

const PORT = process.env.PORT || 3000;
// Runs inside the proxied page: sends clicks, forms and popups back through the proxy
function clientScript() {
  var B = window.__PB__;
  function px(u) {
    try {
      if (!u || /^(data:|javascript:|mailto:|tel:|#|blob:)/i.test(u) || u.indexOf('/proxy?url=') === 0) return u;
      return '/proxy?url=' + encodeURIComponent(new URL(u, B).href);
    } catch (e) { return u; }
  }
  document.addEventListener('click', function (e) {
    var a = e.target.closest && e.target.closest('a[href]');
    if (!a) return;
    var h = a.getAttribute('href'), p = px(h);
    if (p !== h) { e.preventDefault(); location.href = p; }
  }, true);
  document.addEventListener('submit', function (e) {
    var f = e.target;
    if ((f.method || 'get').toLowerCase() !== 'get') return;
    e.preventDefault();
    var act = f.getAttribute('action') || '';
    if (act.indexOf('/proxy?url=') === 0) act = decodeURIComponent(act.slice(11));
    var url = new URL(act || B, B);
    new FormData(f).forEach(function (v, k) { url.searchParams.set(k, v); });
    location.href = px(url.href);
  }, true);
  var _open = window.open;
  window.open = function (u) { return _open.call(window, px(u)); };
}

const HOME = `<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Proxy</title>
<style>
  body{font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#111;color:#eee}
  form{display:flex;gap:8px;width:min(600px,90vw)}
  input{flex:1;padding:12px;border-radius:8px;border:1px solid #444;background:#222;color:#eee;font-size:16px}
  button{padding:12px 20px;border:0;border-radius:8px;background:#4f8cff;color:#fff;font-size:16px;cursor:pointer}
</style></head>
<body><form action="/proxy" method="get">
  <input name="url" placeholder="example.com" autofocus required>
  <button>Go</button>
</form></body></html>`;

function isPrivateIp(ip) {
  if (net.isIPv6(ip)) return ip === '::1' || ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe80');
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) ||
         (a === 192 && b === 168) || (a === 169 && b === 254);
}

const prox = (link, base) => {
  try {
    if (/^(data:|javascript:|mailto:|#)/i.test(link)) return link;
    return '/proxy?url=' + encodeURIComponent(new URL(link, base).href);
  } catch { return link; }
};

http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://localhost');

  if (u.pathname === '/') {
    res.writeHead(200, { 'content-type': 'text/html' });
    return res.end(HOME);
  }
  if (u.pathname !== '/proxy') { res.writeHead(404); return res.end('Not found'); }

  let target = (u.searchParams.get('url') || '').trim();
  if (!/^https?:\/\//i.test(target)) target = 'https://' + target;

  let parsed;
  try { parsed = new URL(target); } catch { res.writeHead(400); return res.end('Invalid URL'); }

  try {
    // Block requests to internal/private addresses (SSRF protection)
    const { address } = await dns.lookup(parsed.hostname);
    if (isPrivateIp(address)) { res.writeHead(403); return res.end('Blocked address'); }

    const upstream = await fetch(parsed.href, {
            signal: AbortSignal.timeout(15000),
      redirect: 'manual',
      headers: { 'user-agent': req.headers['user-agent'] || 'Mozilla/5.0', 'accept': req.headers['accept'] || '*/*' },
    });

    // Rewrite redirects so they stay inside the proxy
    if (upstream.status >= 300 && upstream.status < 400 && upstream.headers.get('location')) {
      res.writeHead(302, { location: prox(upstream.headers.get('location'), parsed.href) });
      return res.end();
    }

    const type = upstream.headers.get('content-type') || 'application/octet-stream';
    const body = Buffer.from(await upstream.arrayBuffer());
    const headers = { 'content-type': type };

     if (type.includes('text/html')) {
      const inject = '<script>window.__PB__=' + JSON.stringify(parsed.href).replace(/</g, '\\u003c') +
                     ';(' + clientScript.toString() + ')();</script>';
      let html = body.toString('utf8')
        .replace(/<base[^>]*>/gi, '')
        .replace(/<meta[^>]+http-equiv=["']?content-security-policy["']?[^>]*>/gi, '')
        .replace(/\b(href|src|action)=(["'])(.*?)\2/gi,
          (_, attr, q, val) => `${attr}=${q}${prox(val.replace(/&amp;/g, '&'), parsed.href)}${q}`);
      html = /<head[^>]*>/i.test(html) ? html.replace(/<head[^>]*>/i, m => m + inject) : inject + html;
      res.writeHead(upstream.status, headers);
      return res.end(html);
    }

    if (type.includes('text/css')) {
      const css = body.toString('utf8').replace(/url\((['"]?)(.*?)\1\)/gi,
        (m, q, val) => `url(${q}${prox(val, parsed.href)}${q})`);
      res.writeHead(upstream.status, headers);
      return res.end(css);
    }
    }

    res.writeHead(upstream.status, headers);
    res.end(body);
  } catch (err) {
    res.writeHead(502, { 'content-type': 'text/plain' });
    res.end('Could not load that site: ' + err.message);
  }
}).listen(PORT, () => console.log(`Proxy running at http://localhost:${PORT}`));
