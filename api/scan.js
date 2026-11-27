
const dns = require("node:dns/promises");
const net = require("node:net");

function isPrivate(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split(".").map(Number);
    return (
      p[0] === 10 ||
      p[0] === 127 ||
      p[0] === 0 ||
      p[0] === 169 && p[1] === 254 ||
      p[0] === 172 && p[1] >= 16 && p[1] <= 31 ||
      p[0] === 192 && p[1] === 168 ||
      p[0] >= 224
    );
  }

  if (net.isIPv6(ip)) {
    const x = ip.toLowerCase();
    return (
      x === "::1" ||
      x === "::" ||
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

async function validateHost(host) {
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local")
  ) throw new Error("Forbidden host");

  const records = await dns.lookup(host, {
    all:true,
    verbatim:true
  });

  if (!records.length || records.some(r => isPrivate(r.address))) {
    throw new Error("Forbidden address");
  }
}

function extractVideos(html,base) {
  const found = new Set();

  function add(value) {
    try {
      const url = new URL(value,base);

      if (
        ["http:","https:"].includes(url.protocol) &&
        /\.(mp4|webm|ogg|mov|m4v)(?:$|[?#])/i.test(url.href)
      ) found.add(url.href);
    } catch {}
  }

  const patterns = [
    /<(?:video|source)\b[^>]*?\bsrc\s*=\s*["']([^"']+)/gi,
    /<meta\b[^>]*(?:property|name)=["'](?:og:video(?::url)?|twitter:player:stream)["'][^>]*content=["']([^"']+)/gi,
    /<meta\b[^>]*content=["']([^"']+)["'][^>]*(?:property|name)=["'](?:og:video(?::url)?|twitter:player:stream)["']/gi
  ];

  for (const pattern of patterns) {
    for (const match of html.matchAll(pattern)) add(match[1]);
  }

  return [...found];
}

module.exports = async function handler(req,res) {
  if (req.method !== "GET") {
    return res.status(405).json({error:"Method not allowed"});
  }

  let target;

  try {
    target = new URL(req.query.url);

    if (!["https:","http:"].includes(target.protocol)) {
      throw new Error("Invalid protocol");
    }

    if (!/\.html?$/i.test(target.pathname)) {
      throw new Error("HTML only");
    }

    if (target.username || target.password) {
      throw new Error("Credentials not allowed");
    }

    await validateHost(target.hostname);

    const response = await fetch(target.href,{
      headers:{
        "User-Agent":"Mozilla/5.0",
        "Accept":"text/html"
      },
      redirect:"manual",
      signal:AbortSignal.timeout(12000)
    });

    if (response.status >= 300 && response.status < 400) {
      throw new Error("Redirect not supported");
    }

    if (!response.ok) {
      throw new Error("Website unavailable");
    }

    const type = response.headers.get("content-type") || "";

    if (!type.includes("text/html")) {
      throw new Error("Not an HTML page");
    }

    const reader = response.body.getReader();
    const chunks = [];
    let size = 0;

    while (true) {
      const {done,value} = await reader.read();
      if (done) break;

      size += value.length;

      if (size > 5_000_000) {
        await reader.cancel();
        throw new Error("Page too large");
      }

      chunks.push(value);
    }

    const html = new TextDecoder().decode(
      Buffer.concat(chunks)
    );

    const videos = extractVideos(html,target.href);

    return res.status(200).json({
      success:true,
      videos
    });

  } catch(error) {
    return res.status(400).json({
      success:false,
      error:"Unable to scan website"
    });
  }
};
