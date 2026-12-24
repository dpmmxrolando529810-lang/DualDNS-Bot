// DualDNS Real VPN - All-in-One Telegram Bot + Built-in VLESS (Port 443)
// 100% Free | Single Cloudflare Worker | Zero Error 1101 | No PC | No Bank Card

const REPO = "dpmmxrolando529810-lang/DualDnsRealVPN";
const GH_API = `https://api.github.com/repos/${REPO}/releases/latest`;
const APK_URL = `https://github.com/${REPO}/releases/latest/download/DualDnsRealVPN-latest.apk`;
const IOS_WG = "https://apps.apple.com/app/wireguard/id1441195209";
const AND_WG = "https://play.google.com/store/apps/details?id=com.wireguard.android";
const IOS_HID = "https://apps.apple.com/us/app/hiddify-proxy-vpn/id6596777532";
const AND_V2 = "https://github.com/2dust/v2rayNG/releases";
const DEF_UUID = "d342d11e-d424-4583-b36e-524ab1f0afa4";
const DEF_PROXY = "proxyip.cmliussss.net";
const WARP_PUB = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
const WARP_EP = "162.159.192.1:2408";
const WARP_URLS = [
  "https://api.cloudflareclient.com/v0a2158/reg",
  "https://api.cloudflareclient.com/v0a2405/reg",
  "https://api.cloudflareclient.com/v0a1922/reg"
];

// --- Built-in VLESS + WebSocket + TLS (Port 443) ---
const uuidBytes = (u) => {
  const h = u.replace(/-/g, "").toLowerCase(), o = new Uint8Array(16);
  for (let i = 0; i < 16; i++) o[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return o;
};

function parseVless(buf, uBytes) {
  if (buf.byteLength < 24) return { err: 1 };
  const v = new DataView(buf), b = new Uint8Array(buf);
  for (let i = 0; i < 16; i++) if (b[1 + i] !== uBytes[i]) return { err: 1 };
  const ol = b[17];
  if (b[18 + ol] !== 1) return { err: 1 };
  const pi = 19 + ol, port = v.getUint16(pi, false), ai = pi + 2, at = b[ai];
  let host = "", idx = 0;
  if (at === 1) { host = `${b[ai+1]}.${b[ai+2]}.${b[ai+3]}.${b[ai+4]}`; idx = ai + 5; }
  else if (at === 2) { const l = b[ai+1]; host = new TextDecoder().decode(b.subarray(ai+2, ai+2+l)); idx = ai + 2 + l; }
  else if (at === 3) { const p = []; for (let i = 0; i < 8; i++) p.push(v.getUint16(ai+1+i*2, false).toString(16)); host = `[${p.join(":")}]`; idx = ai + 17; }
  else return { err: 1 };
  return { err: 0, ver: b[0], host, port, idx };
}

async function handleVless(req, uuid, proxyIp) {
  const { connect } = await import("cloudflare:sockets");
  const pair = new WebSocketPair(), [client, server] = Object.values(pair);
  server.accept();
  const uBytes = uuidBytes(uuid);
  const edHdr = req.headers.get("sec-websocket-protocol") || "";
  let early = null;
  if (edHdr) try {
    const bin = atob(edHdr.replace(/-/g, "+").replace(/_/g, "/")), a = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
    early = a.buffer;
  } catch (_) {}

  let sock = null, writer = null, closed = false;
  const done = () => { if (!closed) { closed = true; try { server.close(); } catch (_) {} try { sock?.close(); } catch (_) {} } };

  const onChunk = async (buf) => {
    if (writer) { await writer.write(new Uint8Array(buf)); return; }
    const p = parseVless(buf, uBytes);
    if (p.err) { done(); return; }
    try { sock = connect({ hostname: p.host, port: p.port }); await sock.opened; }
    catch (_) { const [ph, pp] = (proxyIp || DEF_PROXY).split(":"); sock = connect({ hostname: ph, port: Number(pp) || p.port }); await sock.opened; }
    writer = sock.writable.getWriter();
    const init = new Uint8Array(buf, p.idx);
    if (init.byteLength > 0) await writer.write(init);
    let hdrSent = false;
    const reader = sock.readable.getReader();
    (async () => {
      try {
        while (true) {
          const { done: eof, value } = await reader.read();
          if (eof || server.readyState !== 1) break;
          if (!hdrSent) { hdrSent = true; const f = new Uint8Array(2 + value.byteLength); f[0] = p.ver; f[1] = 0; f.set(value, 2); server.send(f); }
          else server.send(value);
        }
      } catch (_) {} finally { done(); }
    })();
  };

  let q = Promise.resolve();
  if (early) q = q.then(() => onChunk(early)).catch(done);
  server.addEventListener("message", (e) => { if (e.data instanceof ArrayBuffer) q = q.then(() => onChunk(e.data)).catch(done); });
  server.addEventListener("close", done);
  server.addEventListener("error", done);
  return new Response(null, { status: 101, webSocket: client });
}

// --- Pure-JS RFC 7748 X25519 + PKWARE ZIP ---
const P = (1n << 255n) - 19n, A24 = 121665n;
const mod = (a) => { const r = a % P; return r >= 0n ? r : r + P; };
function modInv(a) { let r = 1n, b = mod(a), e = P - 2n; while (e > 0n) { if (e & 1n) r = (r * b) % P; b = (b * b) % P; e >>= 1n; } return r; }
function x25519Pub(priv) {
  const kb = new Uint8Array(priv); kb[0] &= 248; kb[31] &= 127; kb[31] |= 64;
  let k = 0n; for (let i = 31; i >= 0; i--) k = (k << 8n) | BigInt(kb[i]);
  let x2 = 1n, z2 = 0n, x3 = 9n, z3 = 1n, sw = 0n;
  for (let t = 254; t >= 0; t--) {
    const kt = (k >> BigInt(t)) & 1n; sw ^= kt;
    if (sw === 1n) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
    sw = kt;
    const A = mod(x2 + z2), AA = mod(A * A), B = mod(x2 - z2), BB = mod(B * B), E = mod(AA - BB);
    const C = mod(x3 + z3), D = mod(x3 - z3), DA = mod(D * A), CB = mod(C * B);
    x3 = mod((DA + CB) * (DA + CB)); z3 = mod(9n * mod((DA - CB) * (DA - CB)));
    x2 = mod(AA * BB); z2 = mod(E * mod(AA + mod(A24 * E)));
  }
  if (sw === 1n) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
  let u = mod(x2 * modInv(z2)); const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) { out[i] = Number(u & 0xffn); u >>= 8n; }
  return out;
}
const b64 = (bytes) => { let s = ""; for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]); return btoa(s); };
const b64uEnc = (str) => b64(new TextEncoder().encode(str)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const b64uDec = (s) => { let x = s.replace(/-/g, "+").replace(/_/g, "/"); while (x.length % 4) x += "="; const bin = atob(x), a = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i); return new TextDecoder().decode(a); };

const CRC_T = (() => { const t = new Uint32Array(256); for (let i = 0; i < 256; i++) { let c = i; for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1); t[i] = c >>> 0; } return t; })();
const crc32 = (b) => { let c = 0xffffffff; for (let i = 0; i < b.length; i++) c = CRC_T[(c ^ b[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

function makeZip(files) {
  const enc = new TextEncoder(), lp = [], cp = []; let off = 0;
  for (const f of files) {
    const nb = enc.encode(f.name), db = enc.encode(f.content), crc = crc32(db);
    const lh = new Uint8Array(30 + nb.length), lv = new DataView(lh.buffer);
    lv.setUint32(0, 0x04034b50, true); lv.setUint16(4, 20, true); lv.setUint16(12, 0x5421, true);
    lv.setUint32(14, crc, true); lv.setUint32(18, db.length, true); lv.setUint32(22, db.length, true); lv.setUint16(26, nb.length, true);
    lh.set(nb, 30); lp.push(lh, db);
    const ch = new Uint8Array(46 + nb.length), cv = new DataView(ch.buffer);
    cv.setUint32(0, 0x02014b50, true); cv.setUint16(4, 20, true); cv.setUint16(6, 20, true); cv.setUint16(14, 0x5421, true);
    cv.setUint32(16, crc, true); cv.setUint32(20, db.length, true); cv.setUint32(24, db.length, true); cv.setUint16(28, nb.length, true); cv.setUint32(42, off, true);
    ch.set(nb, 46); cp.push(ch); off += lh.length + db.length;
  }
  const csz = cp.reduce((s, p) => s + p.length, 0), eo = new Uint8Array(22), ev = new DataView(eo.buffer);
  ev.setUint32(0, 0x06054b50, true); ev.setUint16(8, files.length, true); ev.setUint16(10, files.length, true); ev.setUint32(12, csz, true); ev.setUint32(16, off, true);
  const out = new Uint8Array(off + csz + 22); let p = 0;
  for (const a of lp) { out.set(a, p); p += a.length; }
  for (const a of cp) { out.set(a, p); p += a.length; }
  out.set(eo, p); return out;
}

// --- WARP Config + Telegram Helpers ---
async function regWarp() {
  const priv = new Uint8Array(32); crypto.getRandomValues(priv); priv[0] &= 248; priv[31] &= 127; priv[31] |= 64;
  const body = JSON.stringify({ key: b64(x25519Pub(priv)), install_id: "", fcm_token: "", tos: new Date().toISOString(), model: "PC", serial_number: "", locale: "en_US" });
  for (const u of WARP_URLS) {
    try {
      const r = await fetch(u, { method: "POST", headers: { "Content-Type": "application/json", "User-Agent": "okhttp/3.12.1" }, body });
      if (!r.ok) continue;
      const d = await r.json();
      return { k: b64(priv), v4: d?.config?.interface?.addresses?.v4 || "172.16.0.2", v6: d?.config?.interface?.addresses?.v6 || "", p: d?.config?.peers?.[0]?.public_key || WARP_PUB };
    } catch (_) {}
  }
  throw new Error("WARP API busy");
}

function buildConf(a, google) {
  const v6 = a.v6 && a.v6.includes(":");
  const dns = google ? (v6 ? "8.8.8.8, 8.8.4.4, 2001:4860:4860::8888, 2001:4860:4860::8844" : "8.8.8.8, 8.8.4.4") : (v6 ? "1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001" : "1.1.1.1, 1.0.0.1");
  return `[Interface]\nPrivateKey = ${a.k}\nAddress = ${v6 ? `${a.v4}/32, ${a.v6}/128` : `${a.v4}/32`}\nDNS = ${dns}\nMTU = 1392\n\n[Peer]\nPublicKey = ${a.p}\nAllowedIPs = ${v6 ? "0.0.0.0/0, ::/0" : "0.0.0.0/0"}\nEndpoint = ${WARP_EP}\nPersistentKeepalive = 15`;
}

const tg = (t, m, b) => fetch(`https://api.telegram.org/bot${t}/${m}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(b) });
const sendDoc = (t, c, name, data, mime, cap) => { const f = new FormData(); f.append("chat_id", String(c)); f.append("caption", cap); f.append("document", new Blob([data], { type: mime }), name); return fetch(`https://api.telegram.org/bot${t}/sendDocument`, { method: "POST", body: f }); };
const MENU = { inline_keyboard: [[{ text: "🛡️ Mobile Data & Blocked Wi-Fi (VLESS 443)", callback_data: "vless" }], [{ text: "⚡ Wi-Fi Max Speed (WireGuard Full Pack)", callback_data: "wg" }], [{ text: "📲 Android App ဒေါင်းမယ် (GitHub Latest)", callback_data: "apk" }], [{ text: "📱 ထည့်သုံးနည်း လမ်းညွှန်", callback_data: "help" }]] };

async function sendVless(t, c, host, uuid) {
  const p = encodeURIComponent("/?ed=2560");
  const l1 = `vless://${uuid}@162.159.138.232:443?encryption=none&security=tls&sni=${host}&fp=chrome&type=ws&host=${host}&path=${p}#DualDNS_MM_SIM_1`;
  const l2 = `vless://${uuid}@162.159.192.1:443?encryption=none&security=tls&sni=${host}&fp=chrome&type=ws&host=${host}&path=${p}#DualDNS_MM_SIM_2`;
  const l3 = `vless://${uuid}@${host}:443?encryption=none&security=tls&sni=${host}&fp=chrome&type=ws&host=${host}&path=${p}#DualDNS_Direct_443`;
  await tg(t, "sendMessage", { chat_id: c, parse_mode: "HTML", disable_web_page_preview: true, text: `🛡️ Mobile Data & Blocked Wi-Fi (VLESS 443)\n\n1️⃣ Myanmar Clean IP #1:\n<code>${l1}</code>\n\n2️⃣ Myanmar Clean IP #2:\n<code>${l2}</code>\n\n3️⃣ Direct 443:\n<code>${l3}</code>\n\n👆 တစ်ချက်နှိပ် Copy ကူးပြီး App ထဲ Paste ထည့်ချိတ်ပါ\n🤖 Android (v2rayNG): ${AND_V2}\n🍎 iPhone (Hiddify): ${IOS_HID}` });
  await tg(t, "sendPhoto", { chat_id: c, photo: `https://api.qrserver.com/v1/create-qr-code/?size=600x600&margin=20&data=${encodeURIComponent(l1)}`, caption: "📷 VLESS 443 QR Code", reply_markup: MENU });
}

async function sendWgPack(t, c, origin) {
  try {
    const a = await regWarp(), cf = buildConf(a, false), gg = buildConf(a, true);
    const zip = makeZip([{ name: "Cloudflare_1.1.1.1.conf", content: cf }, { name: "Google_8.8.8.8.conf", content: gg }]);
    await sendDoc(t, c, "Cloudflare_1.1.1.1.conf", cf, "text/plain", "1️⃣ Cloudflare 1.1.1.1 (MTU 1392)");
    await sendDoc(t, c, "Google_8.8.8.8.conf", gg, "text/plain", "2️⃣ Google 8.8.8.8 (MTU 1392)");
    await sendDoc(t, c, "DualDNS_OneTap_Import.zip", zip, "application/zip", "3️⃣ 1-Tap ZIP (1.1.1.1 + 8.8.8.8 နှစ်ခုပေါင်း)");
    await tg(t, "sendPhoto", { chat_id: c, photo: `https://api.qrserver.com/v1/create-qr-code/?size=600x600&margin=20&data=${encodeURIComponent(cf)}`, caption: "4️⃣ QR — Cloudflare 1.1.1.1" });
    await tg(t, "sendPhoto", { chat_id: c, photo: `https://api.qrserver.com/v1/create-qr-code/?size=600x600&margin=20&data=${encodeURIComponent(gg)}`, caption: "5️⃣ QR — Google 8.8.8.8" });
    const d = b64uEnc(JSON.stringify(a));
    await tg(t, "sendMessage", { chat_id: c, disable_web_page_preview: true, reply_markup: MENU, text: `6️⃣ 🔗 Direct Links\n\n📦 ZIP: ${origin}/dl/zip?d=${d}\n🟠 1.1.1.1: ${origin}/dl/cf?d=${d}\n🔵 8.8.8.8: ${origin}/dl/gg?d=${d}\n🍎 iOS WireGuard: ${IOS_WG}\n🤖 Android WireGuard: ${AND_WG}\n⚡ Android APK: ${APK_URL}` });
  } catch (e) { await tg(t, "sendMessage", { chat_id: c, text: `❌ ခဏနေပြီး ပြန်နှိပ်ပေးပါ (${String(e).slice(0, 60)})`, reply_markup: MENU }); }
}

async function sendApk(t, c) {
  let tag = "Latest", url = APK_URL, mb = "";
  try {
    const r = await fetch(GH_API, { headers: { "User-Agent": "DualDNS-Bot/1.0" } });
    if (r.ok) { const j = await r.json(); tag = j.tag_name || tag; const a = (j.assets || []).find(x => x.name?.endsWith(".apk")); if (a) { url = a.browser_download_url || url; if (a.size) mb = ` (${(a.size / 1048576).toFixed(2)} MB)`; } }
  } catch (_) {}
  const res = await tg(t, "sendDocument", { chat_id: c, document: url, caption: `📲 DualDNS Real VPN (${tag}${mb})\n🔗 ${url}`, reply_markup: MENU }).then(r => r.json()).catch(() => ({ ok: false }));
  if (!res.ok) await tg(t, "sendMessage", { chat_id: c, disable_web_page_preview: true, reply_markup: MENU, text: `📲 DualDNS Real VPN (${tag}${mb})\n👇 Download:\n${url}` });
}

async function getSecretStr(val) {
  if (!val) return "";
  if (typeof val === "string") return val.trim();
  if (typeof val.get === "function") return String(await val.get()).trim();
  return String(val).trim();
}

export default {
  async fetch(req, env) {
    try {
      const uuid = (await getSecretStr(env?.UUID)) || DEF_UUID;
      const proxyIp = (await getSecretStr(env?.PROXYIP)) || DEF_PROXY;
      if ((req.headers.get("Upgrade") || "").toLowerCase() === "websocket") return await handleVless(req, uuid, proxyIp);
      const t = await getSecretStr(env?.BOT_TOKEN);
      const url = new URL(req.url);
      if (req.method === "GET" && url.pathname.startsWith("/dl/")) {
        const a = JSON.parse(b64uDec(url.searchParams.get("d") || ""));
        if (url.pathname === "/dl/cf") return new Response(buildConf(a, false), { headers: { "Content-Type": "text/plain", "Content-Disposition": 'attachment; filename="Cloudflare_1.1.1.1.conf"' } });
        if (url.pathname === "/dl/gg") return new Response(buildConf(a, true), { headers: { "Content-Type": "text/plain", "Content-Disposition": 'attachment; filename="Google_8.8.8.8.conf"' } });
        if (url.pathname === "/dl/zip") return new Response(makeZip([{ name: "Cloudflare_1.1.1.1.conf", content: buildConf(a, false) }, { name: "Google_8.8.8.8.conf", content: buildConf(a, true) }]), { headers: { "Content-Type": "application/zip", "Content-Disposition": 'attachment; filename="DualDNS_OneTap_Import.zip"' } });
      }
      if (!t) return new Response("BOT_TOKEN မတွေ့သေးပါ — Worker Settings -> Variables and Secrets မှာ BOT_TOKEN ထည့်ပြီး Deploy နှိပ်ပါ။", { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8" } });
      if (req.method === "GET" && url.pathname === "/setup") {
        const r = await tg(t, "setWebhook", { url: `${url.origin}/webhook` }).then(x => x.json());
        return new Response(r.ok ? "✅ SUCCESS! Telegram Bot + VLESS (443) ချိတ်ဆက်ပြီးပါပြီ! Telegram မှာ /start ပို့စမ်းပါ။" : "❌ Telegram Error: " + JSON.stringify(r), { headers: { "Content-Type": "text/plain; charset=utf-8" } });
      }
      if (req.method === "POST" && url.pathname === "/webhook") {
        const u = await req.json();
        if (u.message?.chat) {
          const cid = u.message.chat.id, txt = (u.message.text || "").trim();
          if (txt === "/vless") await sendVless(t, cid, url.hostname, uuid);
          else if (txt === "/get") await sendWgPack(t, cid, url.origin);
          else if (txt === "/apk") await sendApk(t, cid);
          else await tg(t, "sendMessage", { chat_id: cid, text: "⚡ DualDNS Real VPN — All-in-One Free Bot\n\nအောက်က လိုချင်တဲ့ ခလုတ်ကို နှိပ်ပါ 👇", reply_markup: MENU });
        } else if (u.callback_query) {
          const q = u.callback_query, cid = q.message?.chat?.id, d = q.data;
          await tg(t, "answerCallbackQuery", { callback_query_id: q.id, text: "ခဏစောင့်ပါ... ⏳" });
          if (cid) {
            if (d === "vless") await sendVless(t, cid, url.hostname, uuid);
            else if (d === "wg") await sendWgPack(t, cid, url.origin);
            else if (d === "apk") await sendApk(t, cid);
            else await tg(t, "sendMessage", { chat_id: cid, reply_markup: MENU, text: "📱 ထည့်သုံးနည်း\n\n🛡️ VLESS (Mobile Data / Blocked Wi-Fi): vless:// လင့်ခ်ကို နှိပ် Copy ကူး -> Android (v2rayNG) / iPhone (Hiddify) -> + -> Import from Clipboard -> Connect!\n\n⚡ WireGuard (Wi-Fi): ZIP ဖိုင်ကို iPhone WireGuard (+ -> Create from file or archive) ထဲ ထည့်ပါ။ Android ဆိုရင် APK ဒေါင်းသုံးပါ။" });
          }
        }
        return new Response("OK", { status: 200 });
      }
      return new Response("DualDNS Real VPN Bot + VLESS (443) Running! Open /setup", { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8" } });
    } catch (err) {
      return new Response("DEBUG ERROR: " + (err?.stack || String(err)), { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8" } });
    }
  }
};