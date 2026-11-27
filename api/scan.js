const dns = require("node:dns/promises");
const net = require("node:net");

function isPrivate(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split(".").map(Number);
    return (
      p[0] === 10 ||
      p[0] === 127 ||
      p[0] === 0 ||
      (p[0] === 169 && p[1] === 254) ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) ||
      p[0] >= 224
    );
  }
  if (net.isIPv6(ip)) {
    const x = ip.toLowerCase();
    return (
      x === "::" ||
      x === "::1" ||
      x.startsWith("fc") ||
      x.startsWith("fd") ||
      x.startsWith("fe8") ||
      x.startsWith("fe9") ||
      x.startsWith("fea") ||
      x.startsWith("feb") ||
      x.startsWith("::ffff:127.")
    );
  }
  return true;
}

async function checkHost(host) {
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".localhost")) {
    throw new Error("Forbidden hostname");
  }
  const records = await dns.lookup(host, { all: true, verbatim: true });
  if (!records.length || records.some(r => isPrivate(r.address))) {
    throw new Error("Private IP blocked");
  }
}

function extractMP4(html, base) {
  const found = new Set();
  const clean = html
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/\\\//g, "/")
    .replace(/\\u0026/g, "&")
    .replace(/\\u002F/g, "/");

  const regex = /(?:content|src|href|url|file|source)\s*[:=]\s*["']([^"']+?\.mp4(?:\?[^"']*)?)["']|["']([^"']+?\.mp4(?:\?[^"']*)?)["']|((?:https?:)?\/\/[^\s"'<>\\]+?\.mp4(?:\?[^\s"'<>\\]*)?)/gi;

  for (const m of clean.matchAll(regex)) {
    let value = m[1] || m[2] || m[3];
    if (!value) continue;
    value = value.trim().replace(/[),;}\]]+$/, "");
    try {
      const url = new URL(value, base);
      if (["http:", "https:"].includes(url.protocol) && /\.mp4$/i.test(url.pathname)) {
        found.add(url.href);
      }
    } catch {}
  }
  return [...found];
}

module.exports = async function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).json({ success: false, error: "Method not allowed" });
  }
  try {
    const rawUrl = req.query.url;
    if (!rawUrl) throw new Error("URL is missing");
    const target = new URL(rawUrl);
    if (!["http:", "https:"].includes(target.protocol)) throw new Error("Invalid URL protocol");
    if (target.username || target.password) throw new Error("URL credentials are not allowed");

    await checkHost(target.hostname);

    const response = await fetch(target.href, {
      headers: {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml"
      },
      redirect: "follow",
      signal: AbortSignal.timeout(15000)
    });

    if (!response.ok) throw new Error("Website returned HTTP " + response.status);

    const html = await response.text();

    // === MODE DEBUG ===
    // Kalo ada ?debug=1, keluarin isi HTML mentah yang didapet fetch
    if (req.query.debug === "1") {
      const lower = html.toLowerCase();
      const idx = lower.indexOf(".mp4");
      const idxContent = lower.indexOf('content="http');
      return res.status(200).json({
        finalUrl: response.url,
        htmlLength: html.length,
        hasMp4: idx !== -1,
        aroundMp4: idx !== -1 ? html.slice(Math.max(0, idx - 300), idx + 300) : "GAK ADA MP4 DI SINI",
        aroundContent: idxContent !== -1 ? html.slice(Math.max(0, idxContent - 100), idxContent + 500) : "GAK ADA content=http",
        preview: html.slice(0, 1500)
      });
    }
    // === MODE NORMAL ===
    const videos = extractMP4(html, response.url || target.href);
    if (!videos.length) {
      return res.status(200).json({ success: false, error: "no mp4 source found" });
    }
    return res.status(200).json({ success: true, total: videos.length, videos });
  } catch (error) {
    console.error("VEXDOWN SCAN ERROR:", error);
    return res.status(400).json({ success: false, error: error.message || "Unknown error" });
  }
};
