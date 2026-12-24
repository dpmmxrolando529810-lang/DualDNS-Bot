// DualDNS Real VPN — 100% Free Vercel Telegram Bot (Zero Dependencies, Zero Subfolders)
// Delivers: Cloudflare 1.1.1.1 + Google 8.8.8.8 (.conf, 1-Tap ZIP, QR Codes, Direct Links) + Auto-Latest Android APK
import { generateKeyPairSync } from "node:crypto";

const REPO = "dpmmxrolando529810-lang/DualDnsRealVPN";
const GH_API = `https://api.github.com/repos/${REPO}/releases/latest`;
const APK_URL = `https://github.com/${REPO}/releases/latest/download/DualDnsRealVPN-latest.apk`;
const IOS_WG = "https://apps.apple.com/app/wireguard/id1441195209";
const AND_WG = "https://play.google.com/store/apps/details?id=com.wireguard.android";
const WARP_PUB = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
const WARP_EP = "162.159.192.1:2408";
const WARP_URLS = [
  "https://api.cloudflareclient.com/v0a2158/reg",
  "https://api.cloudflareclient.com/v0a2405/reg",
  "https://api.cloudflareclient.com/v0a1922/reg"
];

// --- Native Node.js RFC 7748 X25519 WireGuard Keygen ---
export function genWgKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  const privDer = privateKey.export({ type: "pkcs8", format: "der" });
  const pubDer = publicKey.export({ type: "spki", format: "der" });
  return {
    privB64: privDer.subarray(privDer.length - 32).toString("base64"),
    pubB64: pubDer.subarray(pubDer.length - 32).toString("base64")
  };
}

export const b64uEnc = (str) => Buffer.from(str, "utf8").toString("base64url");
export const b64uDec = (s) => Buffer.from(s, "base64url").toString("utf8");

// --- Pure-JS PKWARE CRC32 + Uncompressed ZIP Builder ---
const CRC_T = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();

const crc32 = (b) => {
  let c = 0xffffffff;
  for (let i = 0; i < b.length; i++) c = CRC_T[(c ^ b[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};

export function makeZip(files) {
  const lp = [];
  const cp = [];
  let off = 0;
  for (const f of files) {
    const nb = Buffer.from(f.name, "utf8");
    const db = Buffer.from(f.content, "utf8");
    const crc = crc32(db);
    const lh = Buffer.alloc(30 + nb.length);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0x5421, 12);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(db.length, 18);
    lh.writeUInt32LE(db.length, 22);
    lh.writeUInt16LE(nb.length, 26);
    nb.copy(lh, 30);
    lp.push(lh, db);

    const ch = Buffer.alloc(46 + nb.length);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0x5421, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(db.length, 20);
    ch.writeUInt32LE(db.length, 24);
    ch.writeUInt16LE(nb.length, 28);
    ch.writeUInt32LE(off, 42);
    nb.copy(ch, 46);
    cp.push(ch);
    off += lh.length + db.length;
  }
  const csz = cp.reduce((s, p) => s + p.length, 0);
  const eo = Buffer.alloc(22);
  eo.writeUInt32LE(0x06054b50, 0);
  eo.writeUInt16LE(files.length, 8);
  eo.writeUInt16LE(files.length, 10);
  eo.writeUInt32LE(csz, 12);
  eo.writeUInt32LE(off, 16);
  return Buffer.concat([...lp, ...cp, eo]);
}

// --- Cloudflare WARP Free Registration + Config Builder ---
async function regWarp() {
  const { privB64, pubB64 } = genWgKeyPair();
  const body = JSON.stringify({
    key: pubB64,
    install_id: "",
    fcm_token: "",
    tos: new Date().toISOString(),
    model: "PC",
    serial_number: "",
    locale: "en_US"
  });
  for (const u of WARP_URLS) {
    try {
      const r = await fetch(u, {
        method: "POST",
        headers: { "Content-Type": "application/json", "User-Agent": "okhttp/3.12.1" },
        body
      });
      if (!r.ok) continue;
      const d = await r.json();
      return {
        k: privB64,
        v4: d?.config?.interface?.addresses?.v4 || "172.16.0.2",
        v6: d?.config?.interface?.addresses?.v6 || "",
        p: d?.config?.peers?.[0]?.public_key || WARP_PUB
      };
    } catch (_) {}
  }
  throw new Error("WARP API busy");
}

export function buildConf(a, google) {
  const v6 = a.v6 && a.v6.includes(":");
  const dns = google
    ? (v6 ? "8.8.8.8, 8.8.4.4, 2001:4860:4860::8888, 2001:4860:4860::8844" : "8.8.8.8, 8.8.4.4")
    : (v6 ? "1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001" : "1.1.1.1, 1.0.0.1");
  return `[Interface]\nPrivateKey = ${a.k}\nAddress = ${v6 ? `${a.v4}/32, ${a.v6}/128` : `${a.v4}/32`}\nDNS = ${dns}\nMTU = 1392\n\n[Peer]\nPublicKey = ${a.p}\nAllowedIPs = ${v6 ? "0.0.0.0/0, ::/0" : "0.0.0.0/0"}\nEndpoint = ${WARP_EP}\nPersistentKeepalive = 15`;
}

// --- Telegram Bot API Helpers ---
const MENU = {
  inline_keyboard: [
    [{ text: "⚡ WireGuard Full Pack (1.1.1.1 + 8.8.8.8)", callback_data: "wg" }],
    [{ text: "📲 Android App ဒေါင်းမယ် (GitHub Latest)", callback_data: "apk" }],
    [{ text: "📱 ထည့်သုံးနည်း လမ်းညွှန်", callback_data: "help" }]
  ]
};

const tg = (token, method, payload) =>
  fetch(`https://api.telegram.org/bot${token}/${method}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });

const sendDoc = (token, chatId, name, data, mime, caption) => {
  const form = new FormData();
  form.append("chat_id", String(chatId));
  form.append("caption", caption);
  form.append("document", new Blob([data], { type: mime }), name);
  return fetch(`https://api.telegram.org/bot${token}/sendDocument`, {
    method: "POST",
    body: form
  });
};

async function sendWgPack(token, chatId, origin) {
  try {
    const a = await regWarp();
    const cf = buildConf(a, false);
    const gg = buildConf(a, true);
    const zip = makeZip([
      { name: "Cloudflare_1.1.1.1.conf", content: cf },
      { name: "Google_8.8.8.8.conf", content: gg }
    ]);

    await sendDoc(token, chatId, "Cloudflare_1.1.1.1.conf", cf, "text/plain", "1️⃣ Cloudflare 1.1.1.1 (MTU 1392)");
    await sendDoc(token, chatId, "Google_8.8.8.8.conf", gg, "text/plain", "2️⃣ Google 8.8.8.8 (MTU 1392)");
    await sendDoc(token, chatId, "DualDNS_OneTap_Import.zip", zip, "application/zip", "3️⃣ 1-Tap ZIP (1.1.1.1 + 8.8.8.8 နှစ်ခုပေါင်း)");
    await tg(token, "sendPhoto", {
      chat_id: chatId,
      photo: `https://api.qrserver.com/v1/create-qr-code/?size=600x600&margin=20&data=${encodeURIComponent(cf)}`,
      caption: "4️⃣ QR — Cloudflare 1.1.1.1"
    });
    await tg(token, "sendPhoto", {
      chat_id: chatId,
      photo: `https://api.qrserver.com/v1/create-qr-code/?size=600x600&margin=20&data=${encodeURIComponent(gg)}`,
      caption: "5️⃣ QR — Google 8.8.8.8"
    });
    const d = b64uEnc(JSON.stringify(a));
    await tg(token, "sendMessage", {
      chat_id: chatId,
      disable_web_page_preview: true,
      reply_markup: MENU,
      text: `6️⃣ 🔗 Direct Download Links\n\n📦 ZIP: ${origin}/dl/zip?d=${d}\n🟠 1.1.1.1: ${origin}/dl/cf?d=${d}\n🔵 8.8.8.8: ${origin}/dl/gg?d=${d}\n\n🍎 iOS WireGuard: ${IOS_WG}\n🤖 Android WireGuard: ${AND_WG}\n⚡ Android APK: ${APK_URL}`
    });
  } catch (e) {
    await tg(token, "sendMessage", {
      chat_id: chatId,
      text: `❌ ခဏနေပြီး ပြန်နှိပ်ပေးပါ (${String(e?.message || e).slice(0, 60)})`,
      reply_markup: MENU
    });
  }
}

async function sendApk(token, chatId) {
  let tag = "Latest";
  let url = APK_URL;
  let mb = "";
  try {
    const r = await fetch(GH_API, { headers: { "User-Agent": "DualDNS-Bot/1.0" } });
    if (r.ok) {
      const j = await r.json();
      tag = j.tag_name || tag;
      const a = (j.assets || []).find((x) => x.name?.endsWith(".apk"));
      if (a) {
        url = a.browser_download_url || url;
        if (a.size) mb = ` (${(a.size / 1048576).toFixed(2)} MB)`;
      }
    }
  } catch (_) {}

  const res = await tg(token, "sendDocument", {
    chat_id: chatId,
    document: url,
    caption: `📲 DualDNS Real VPN (${tag}${mb})\n🔗 ${url}`,
    reply_markup: MENU
  }).then((r) => r.json()).catch(() => ({ ok: false }));

  if (!res.ok) {
    await tg(token, "sendMessage", {
      chat_id: chatId,
      disable_web_page_preview: true,
      reply_markup: MENU,
      text: `📲 DualDNS Real VPN (${tag}${mb})\n👇 Download Link:\n${url}`
    });
  }
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string" && req.body.trim()) return JSON.parse(req.body);
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? JSON.parse(raw) : {};
}

function getOrigin(req) {
  const proto = req.headers["x-forwarded-proto"] || "https";
  const host = req.headers["x-forwarded-host"] || req.headers.host || "localhost";
  return `${proto}://${host}`;
}

export default async function handler(req, res) {
  try {
    const origin = getOrigin(req);
    const url = new URL(req.url || "/", origin);
    const path = url.pathname;
    const token = (process.env.BOT_TOKEN || "").trim();

    // 1) Direct Download Links (/dl/zip, /dl/cf, /dl/gg)
    if (req.method === "GET" && path.startsWith("/dl/")) {
      const d = url.searchParams.get("d") || "";
      if (!d) return res.status(400).send("Missing config data");
      const a = JSON.parse(b64uDec(d));
      if (path === "/dl/cf") {
        res.setHeader("Content-Type", "text/plain; charset=utf-8");
        res.setHeader("Content-Disposition", 'attachment; filename="Cloudflare_1.1.1.1.conf"');
        return res.status(200).send(buildConf(a, false));
      }
      if (path === "/dl/gg") {
        res.setHeader("Content-Type", "text/plain; charset=utf-8");
        res.setHeader("Content-Disposition", 'attachment; filename="Google_8.8.8.8.conf"');
        return res.status(200).send(buildConf(a, true));
      }
      const zip = makeZip([
        { name: "Cloudflare_1.1.1.1.conf", content: buildConf(a, false) },
        { name: "Google_8.8.8.8.conf", content: buildConf(a, true) }
      ]);
      res.setHeader("Content-Type", "application/zip");
      res.setHeader("Content-Disposition", 'attachment; filename="DualDNS_OneTap_Import.zip"');
      return res.status(200).send(zip);
    }

    // 2) 1-Tap Webhook Setup (/setup)
    if (req.method === "GET" && path === "/setup") {
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      if (!token) {
        return res.status(200).send("<h2>⚠️ BOT_TOKEN မတွေ့သေးပါ — Vercel Settings → Environment Variables မှာ BOT_TOKEN ထည့်ပြီး Redeploy လုပ်ပါ။</h2>");
      }
      const webhookUrl = `${origin}/webhook`;
      const r = await tg(token, "setWebhook", { url: webhookUrl }).then((x) => x.json());
      if (r.ok) {
        return res.status(200).send(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><body style="font-family:system-ui;background:#0f172a;color:#f8fafc;padding:24px;text-align:center"><h2>✅ SUCCESS! ချိတ်ဆက်ပြီးပါပြီ!</h2><p>Telegram Bot ထဲသွားပြီး <b>/start</b> လို့ ပို့စမ်းကြည့်ပါ။</p><p style="color:#94a3b8;font-size:12px">${webhookUrl}</p></body>`);
      }
      return res.status(200).send(`<h2>❌ Telegram Error:</h2><pre>${JSON.stringify(r, null, 2)}</pre>`);
    }

    // 3) Telegram Webhook (/webhook)
    if (req.method === "POST" && path === "/webhook") {
      if (!token) return res.status(200).send("Missing BOT_TOKEN");
      const u = await readJsonBody(req);
      if (u.message?.chat) {
        const cid = u.message.chat.id;
        const txt = (u.message.text || "").trim();
        if (txt === "/get") {
          await sendWgPack(token, cid, origin);
        } else if (txt === "/apk") {
          await sendApk(token, cid);
        } else {
          await tg(token, "sendMessage", {
            chat_id: cid,
            text: "⚡ DualDNS Real VPN — 100% Free Bot\n\nအောက်က လိုချင်တဲ့ ခလုတ်ကို နှိပ်ပါ 👇",
            reply_markup: MENU
          });
        }
      } else if (u.callback_query) {
        const q = u.callback_query;
        const cid = q.message?.chat?.id;
        const d = q.data;
        await tg(token, "answerCallbackQuery", { callback_query_id: q.id, text: "ခဏစောင့်ပါ... ⏳" });
        if (cid) {
          if (d === "wg") {
            await sendWgPack(token, cid, origin);
          } else if (d === "apk") {
            await sendApk(token, cid);
          } else {
            await tg(token, "sendMessage", {
              chat_id: cid,
              reply_markup: MENU,
              text: "📱 ထည့်သုံးနည်း လမ်းညွှန်\n\n🍎 iPhone / iPad:\n1. App Store ကနေ WireGuard App ဒေါင်းပါ\n2. Bot ကပို့ပေးတဲ့ DualDNS_OneTap_Import.zip ကို နှိပ် → Share → WireGuard ရွေးပါ (သို့) WireGuard ထဲ + နှိပ်ပြီး QR Code စကန်ဖတ်ပါ\n3. 1.1.1.1 သို့ 8.8.8.8 ကို ဖွင့်သုံးပါ\n\n🤖 Android:\nBot ကပို့ပေးတဲ့ Android App (APK) ကို ဒေါင်းပြီး Install လုပ်သုံးပါ (သို့) WireGuard App ထဲ .conf / ZIP ထည့်သုံးနိုင်ပါတယ်"
            });
          }
        }
      }
      return res.status(200).send("OK");
    }

    // 4) Root Status Page (/)
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    return res.status(200).send(`<!doctype html>
<html lang="my">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DualDNS Telegram Bot</title>
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#f8fafc;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px}
  .card{background:#1e293b;border-radius:16px;padding:24px;max-width:420px;width:100%;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.35)}
  h1{font-size:20px;margin:0 0 12px}
  p{font-size:14px;line-height:1.6;color:#cbd5e1;margin:0 0 20px}
  .btn{display:inline-block;background:#22c55e;color:#052e16;font-weight:700;text-decoration:none;padding:14px 22px;border-radius:12px;font-size:15px}
  .warn{color:#fbbf24;font-weight:600}
</style>
</head>
<body>
  <div class="card">
    <h1>⚡ DualDNS Telegram Bot</h1>
    ${token
      ? `<p>✅ Bot Server အဆင်သင့်ဖြစ်နေပါပြီ!<br>အောက်က ခလုတ်ကို တစ်ချက်နှိပ်ပြီး Telegram နဲ့ ချိတ်လိုက်ပါ။</p><a class="btn" href="/setup">🔗 Telegram နဲ့ ချိတ်မယ် (1-Tap Setup)</a>`
      : `<p class="warn">⚠️ BOT_TOKEN မတွေ့သေးပါ</p><p>Vercel Project → Settings → Environment Variables မှာ <b>BOT_TOKEN</b> ထည့်ပြီး Redeploy လုပ်ပေးပါ။</p>`
    }
  </div>
</body>
</html>`);
  } catch (err) {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    return res.status(200).send("DEBUG ERROR: " + String(err?.message || err));
  }
}
