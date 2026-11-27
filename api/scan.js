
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
      x.startsWith("feb")
    );
  }

  return true;
}

async function checkHost(host) {
  if (
    host === "localhost" ||
    host.endsWith(".local") ||
    host.endsWith(".localhost")
  ) {
    throw new Error("Forbidden hostname");
  }

  const records = await dns.lookup(host, {
    all: true,
    verbatim: true
  });

  if (!records.length || records.some(r => isPrivate(r.address))) {
    throw new Error("Private IP blocked");
  }
}

function extractMP4(html, base) {
  const found = new Set();

  const regex =
    /(?:https?:)?\/\/[^\s"'<>\\]+?\.mp4(?:\?[^\s"'<>\\]*)?|["']([^"'<>]*?\.mp4(?:\?[^"'<>]*)?)["']/gi;

  for (const match of html.matchAll(regex)) {
    let value = match[1] || match[0];

    value = value
      .replace(/&amp;/g, "&")
      .replace(/\\\//g, "/")
      .replace(/[),;}\]]+$/, "");

    try {
      const url = new URL(value, base);

      if (
        ["http:", "https:"].includes(url.protocol) &&
        /\.mp4$/i.test(url.pathname)
      ) {
        found.add(url.href);
      }
    } catch {}
  }

  return [...found];
}

module.exports = async function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).json({
      success: false,
      error: "Method not allowed"
    });
  }

  try {
    const rawUrl = req.query.url;

    if (!rawUrl) {
      throw new Error("URL is missing");
    }

    const target = new URL(rawUrl);

    if (!["http:", "https:"].includes(target.protocol)) {
      throw new Error("Invalid URL protocol");
    }

    if (target.username || target.password) {
      throw new Error("URL credentials are not allowed");
    }

    await checkHost(target.hostname);

    const response = await fetch(target.href, {
      headers: {
        "User-Agent": "Mozilla/5.0 (compatible; Vexdown/1.0)",
        "Accept": "text/html,application/xhtml+xml"
      },
      redirect: "manual",
      signal: AbortSignal.timeout(15000)
    });

    if (response.status >= 300 && response.status < 400) {
      throw new Error("Website redirected the request");
    }

    if (!response.ok) {
      throw new Error("Website returned HTTP " + response.status);
    }

    const type = response.headers.get("content-type") || "";

    if (!type.includes("text/html")) {
      throw new Error("Website did not return HTML");
    }

    const html = await response.text();

    if (html.length > 5000000) {
      throw new Error("HTML page is too large");
    }

    const videos = extractMP4(html, target.href);

    return res.status(200).json({
      success: true,
      total: videos.length,
      videos
    });

  } catch (error) {
    console.error("VEXDOWN SCAN ERROR:", error);

    return res.status(400).json({
      success: false,
      error: error.message || "Unknown error"
    });
  }
};
