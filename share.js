/*
 * share.js — 分享包：把一批連結打包成「一個網址」或「一個獨立 HTML 檔」。
 *
 * 分享網址 = <檢視頁網址>#p=<壓縮後的資料>。資料放在網址的 # 後面，瀏覽器不會把它送給任何伺服器；
 * 檢視頁是純靜態網頁（share-site/），在收到的人瀏覽器裡解開並顯示。沒有帳號、沒有資料庫。
 * 短網址分享頁（0.6，share-server/）：同一份資料先壓縮再用 AES-GCM 加密，只有密文上傳到分享伺服器；
 * 鑰匙放在網址 # 後面（<伺服器>/s/<id>#<鑰匙>），伺服器看不到內容。sealPack／openPack。
 * 一般腳本（非 ES module），擴充功能與檢視頁共用同一份。
 */
(function (root) {
  'use strict';

  const MAX_ITEMS = 2000;
  const MAX_URL_LENGTH = 2000;
  const MAX_DECODED = 4 * 1024 * 1024; // 解壓縮後上限，防止壓縮炸彈
  const isHttp = (u) => /^https?:\/\//i.test(String(u || ''));

  // 保留原始網址。截短可能捨棄查詢參數或改變目的地，因此整份分享必須拒絕。
  function checkedUrl(value, index) {
    const url = String(value);
    if (url.length > MAX_URL_LENGTH) {
      throw Object.assign(new RangeError(`URL for item ${index + 1} exceeds ${MAX_URL_LENGTH} characters`), {
        code: 'URL_TOO_LONG', itemIndex: index + 1, limit: MAX_URL_LENGTH,
      });
    }
    return url;
  }

  function b64urlEncode(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function b64urlDecode(str) {
    const s = String(str).replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(s + '='.repeat((4 - (s.length % 4)) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function pipe(bytes, stream) {
    const w = stream.writable.getWriter();
    w.write(bytes).catch(() => {});
    w.close().catch(() => {});
    const reader = stream.readable.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_DECODED) { reader.cancel(); throw new Error('too large'); }
      chunks.push(value);
    }
    const out = new Uint8Array(total);
    let p = 0;
    for (const c of chunks) { out.set(c, p); p += c.length; }
    return out;
  }

  // items: 書架項目；opts: { title, tags, notes, covers, isPrivate(item), privateTitles }
  // opts.isPrivate 判定的項目中性顯示：不帶封面、標題預設不帶；privateTitles 才帶原標題（並在包上標 ti）
  function buildPack(items, opts = {}) {
    const priv = opts.isPrivate || (() => false);
    const list = items.filter((i) => isHttp(i.url)).slice(0, MAX_ITEMS).map((i, index) => {
      const p = !!priv(i);
      const o = { u: checkedUrl(i.url, index), t: p && !opts.privateTitles ? '' : String(i.title || '').slice(0, 300) };
      if (opts.tags && i.tags && i.tags.length) o.g = i.tags.slice(0, 20);
      if (opts.notes && i.note) o.n = String(i.note).slice(0, 500);
      if (opts.covers && !p && isHttp(i.cover)) o.c = checkedUrl(i.cover, index);
      return o;
    });
    const pack = { v: 1, t: String(opts.title || '').slice(0, 120), n: list.length, i: list };
    if (opts.privateTitles) pack.ti = 1;
    return pack;
  }

  async function encodePack(pack) {
    const raw = new TextEncoder().encode(JSON.stringify(pack));
    return b64urlEncode(await pipe(raw, new CompressionStream('deflate-raw')));
  }

  // 驗證：資料來自網址或分享伺服器，一律視為不可信。只留 http(s) 連結，限制筆數與長度
  function checkPack(p) {
    if (!p || p.v !== 1 || !Array.isArray(p.i)) throw new Error('bad pack');
    const items = p.i.slice(0, MAX_ITEMS).map((x, index) => x && isHttp(x.u) ? {
      u: checkedUrl(x.u, index),
      t: String(x.t || '').slice(0, 300),
      g: Array.isArray(x.g) ? x.g.slice(0, 20).map((t) => String(t).slice(0, 40)) : [],
      n: x.n ? String(x.n).slice(0, 500) : '',
      c: isHttp(x.c) ? checkedUrl(x.c, index) : '',
      k: x.k ? String(x.k).slice(0, 40) : '',
      a: Array.isArray(x.a) ? x.a.slice(0, 10).map((t) => String(t).slice(0, 60)) : [],
    } : null).filter(Boolean);
    return { title: String(p.t || '').slice(0, 120), items, titles: p.ti === 1 };
  }
  const inflateJson = async (bytes) => JSON.parse(new TextDecoder().decode(await pipe(bytes, new DecompressionStream('deflate-raw'))));
  async function decodePack(str) { return checkPack(await inflateJson(b64urlDecode(str))); }

  // 加密（短網址分享頁）：壓縮 → AES-GCM（256 位元、每次新的 12 位元組 iv）。回傳 { ct: iv＋密文, key }，都是 base64url
  async function sealPack(pack) {
    const raw = await pipe(new TextEncoder().encode(JSON.stringify(pack)), new CompressionStream('deflate-raw'));
    const keyBytes = crypto.getRandomValues(new Uint8Array(32));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, raw));
    const out = new Uint8Array(iv.length + ct.length); out.set(iv); out.set(ct, iv.length);
    return { ct: b64urlEncode(out), key: b64urlEncode(keyBytes) };
  }
  // 解密並驗證；鑰匙不對或密文被改過時 AES-GCM 會丟錯
  async function openPack(ct, keyStr) {
    const all = b64urlDecode(ct), keyBytes = b64urlDecode(keyStr);
    if (keyBytes.length !== 32 || all.length < 13) throw new Error('bad key');
    const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
    const raw = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: all.subarray(0, 12) }, key, all.subarray(12)));
    return checkPack(await inflateJson(raw));
  }
  // 短網址分享頁的網址 → { server, id, key }；不是就回傳 null
  function parseShortUrl(url) {
    const m = /^(https?:\/\/[^/#?]+(?:\/[^#?]*?)?)\/s\/([A-Za-z0-9]{6,24})\/?#([A-Za-z0-9_-]{43})\s*$/.exec(String(url || '').trim());
    return m ? { server: m[1], id: m[2], key: m[3] } : null;
  }

  async function shareUrl(base, pack) {
    return base.replace(/#.*$/, '') + '#p=' + (await encodePack(pack));
  }

  // 各社群平台公開的「分享網址」（不用登入、不用 API）。Threads 依官方文件用 threads.com；其他依各平台常見格式，未逐一實測
  function socialLinks(url, text) {
    const u = encodeURIComponent(url), t = encodeURIComponent(text || '');
    return {
      x: `https://x.com/intent/post?text=${t}&url=${u}`,
      threads: `https://www.threads.com/intent/post?text=${t}&url=${u}`,
      facebook: `https://www.facebook.com/sharer/sharer.php?u=${u}`,
      line: `https://social-plugins.line.me/lineit/share?url=${u}`,
      telegram: `https://t.me/share/url?url=${u}&text=${t}`,
      reddit: `https://www.reddit.com/submit?url=${u}&title=${t}`,
    };
  }

  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  // 獨立 HTML 檔：不載入任何外部資源，連結用 rel=noopener noreferrer；內容全部轉義
  function toStandaloneHtml(pack) {
    const rows = pack.i.map((x) => `<li><a href="${esc(x.u)}" target="_blank" rel="noopener noreferrer nofollow">${esc(x.t || x.u)}</a>${x.g && x.g.length ? ` <span class="g">${x.g.map((t) => '#' + esc(t)).join(' ')}</span>` : ''}${x.n ? `<div class="n">${esc(x.n)}</div>` : ''}<div class="u">${esc(x.u)}</div></li>`).join('\n');
    return `<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>${esc(pack.t || 'Shared links')}</title><style>body{font:16px/1.6 system-ui,-apple-system,"PingFang TC","Noto Sans TC",sans-serif;max-width:820px;margin:0 auto;padding:24px 16px;color:#1c1a18;background:#f7f5f2}h1{font-size:22px}li{margin:0 0 14px;list-style:none}a{color:#c0301a;font-weight:600;text-decoration:none}a:hover{text-decoration:underline}.u{font-size:12px;color:#655f58;overflow-wrap:anywhere}.g{font-size:13px;color:#655f58}.n{font-size:14px;color:#3a3733}ul{padding:0}@media(prefers-color-scheme:dark){body{background:#121212;color:#f2f0ed}a{color:#ff6b4f}.u,.g{color:#a8a5a0}.n{color:#d6d3ce}}</style></head><body><h1>${esc(pack.t || 'Shared links')}</h1><p>${pack.i.length}</p><ul>\n${rows}\n</ul></body></html>`;
  }

  const api = { buildPack, encodePack, decodePack, checkPack, sealPack, openPack, parseShortUrl, socialLinks, shareUrl, toStandaloneHtml, b64urlEncode, b64urlDecode, MAX_ITEMS };
  root.RSShare = api;
  if (typeof module === 'object' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
