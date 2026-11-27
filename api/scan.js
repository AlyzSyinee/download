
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
  if (
    host === "localhost" ||
    host.endsWith(".local") ||
    host.endsWith(".localhost")
  ) {
    throw new Error("Forbidden host");
  }

  const records = await dns.lookup(host,{
    all:true,
    verbatim:true
  });

  if (
    !records.length ||
    records.some(record => isPrivate(record.address))
  ) {
    throw new Error("Forbidden IP");
  }
}

function extractMP4(html,base) {
  const found = new Set();

  function add(value) {
    try {
      value = value
        .replace(/&amp;/g,"&")
        .replace(/\\\//g,"/");

      const url = new URL(value,base);

      if (
        ["http:","https:"].includes(url.protocol) &&
        /\.mp4(?:$|[?#])/i.test(url.href)
      ) {
        found.add(url.href);
      }
    } catch {}
  }

  // Cari URL MP4 secara langsung dalam source
  const direct = /(?:https?:)?\/\/[^\s"'<>\\]+?\.mp4(?:\?[^\s"'<>\\]*)?|(?:src|href|file|url)\s*[:=]\s*["']([^"']+\.mp4(?:\?[^"']*)?)["']/gi;

  for (const match of html.matchAll(direct)) {
    add(match[1] || match[0]);
  }

  // Cari atribut video dan source
  const tags = /<(?:video|source)\b[^>]*>/gi;

  for (const match of html.matchAll(tags)) {
    const src = match[0].match(
      /\bsrc\s*=\s*["']([^"']+)["']/i
    );

    if (src) add(src[1]);
  }

  // Cari metadata Open Graph
  const meta = /<meta\b[^>]*(?:property|name)=["']og:video(?::url)?["'][^>]*content=["']([^"']+)["']/gi;

  for (const match of html.matchAll(meta)) {
    add(match[1]);
  }

  return [...found];
}

module.exports = async function handler(req,res) {
  if (req.method !== "GET") {
    return res.status(405).json({
      error:"Method not allowed"
    });
  }

  try {
    const target = new URL(req.query.url);

    if (!["http:","https:"].includes(target.protocol)) {
      throw new Error("Invalid protocol");
    }

    if (target.username || target.password) {
      throw new Error("Credentials not allowed");
    }

    await checkHost(target.hostname);

    const response = await fetch(target.href,{
      headers:{
        "User-Agent":"Mozilla/5.0",
        "Accept":"text/html"
      },
      redirect:"manual",
      signal:AbortSignal.timeout(12000)
    });

    if (!response.ok) {
      throw new Error("Website unavailable");
    }

    const contentType =
      response.headers.get("content-type") || "";

    if (!contentType.includes("text/html")) {
      throw new Error("Not HTML");
    }

    const reader = response.body.getReader();
    const chunks = [];
    let size = 0;

    while (true) {
      const {done,value} = await reader.read();

      if (done) break;

      size += value.length;

      if (size > 5000000) {
        await reader.cancel();
        throw new Error("Page too large");
      }

      chunks.push(value);
    }

    const html = Buffer.concat(chunks).toString("utf8");

    const videos = extractMP4(html,target.href);

    return res.status(200).json({
      success:true,
      total:videos.length,
      videos
    });

  } catch(error) {
    return res.status(400).json({
      success:false,
      error:"Unable to scan HTML source"
    });
  }
};
