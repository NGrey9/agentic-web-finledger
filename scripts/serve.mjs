#!/usr/bin/env node
// FinLedger Guard — Static Open Agentic Web Server (MVP Profile 0.3).
// Serves static assets with Access-Control-Allow-Origin: * (required for peer discovery/bridge),
// strict realpathSync containment, protocol-relative // & traversal rejection, and stream error handling.

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const MIME = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".hocon": "text/plain; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
});

const BLOCKED_PREFIXES = ["/tests/", "/scripts/", "/.git/", "/node_modules/"];
const BLOCKED_EXACT = new Set([
  "/package.json",
  "/package-lock.json",
  "/.gitignore",
  "/_headers",
  "/vercel.json",
]);

export function createStaticServer(rootDir = ROOT) {
  const absRoot = fs.realpathSync(path.resolve(rootDir));
  return http.createServer((req, res) => {
    const method = req.method || "GET";
    if (method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Accept",
      });
      res.end();
      return;
    }
    if (method !== "GET" && method !== "HEAD") {
      res.writeHead(405, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Method Not Allowed");
      return;
    }

    const rawUrl = req.url || "/";
    if (
      rawUrl.startsWith("//") ||
      rawUrl.includes("\0") ||
      /(?:\.\.|%2e%2e|%2f\.\.|\.\.%2f|%5c|%00)/i.test(rawUrl)
    ) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Forbidden");
      return;
    }

    let reqPath;
    try {
      const parsed = new URL(rawUrl, "http://127.0.0.1");
      reqPath = decodeURIComponent(parsed.pathname);
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }

    if (reqPath.includes("\0") || reqPath.includes("\\") || reqPath.includes("..")) {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }

    const normPath = path.posix.normalize(reqPath);
    const lowerNorm = normPath.toLowerCase();
    if (
      normPath.startsWith("..") ||
      BLOCKED_EXACT.has(lowerNorm) ||
      BLOCKED_PREFIXES.some((p) => lowerNorm.startsWith(p))
    ) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }

    const rel = normPath === "/" ? "index.html" : normPath.replace(/^\/+/, "");
    let candidate = path.resolve(absRoot, rel);
    if (!candidate.startsWith(absRoot + path.sep) && candidate !== absRoot) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Forbidden");
      return;
    }

    try {
      if (fs.existsSync(candidate) && fs.lstatSync(candidate).isDirectory()) {
        candidate = path.join(candidate, "index.html");
      }
      const realFile = fs.realpathSync(candidate);
      if (!realFile.startsWith(absRoot + path.sep)) {
        res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Forbidden");
        return;
      }
      const stat = fs.lstatSync(realFile);
      if (!stat.isFile()) {
        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8", "Access-Control-Allow-Origin": "*" });
        res.end("Not Found");
        return;
      }

      const ext = path.extname(realFile).toLowerCase();
      res.writeHead(200, {
        "Content-Type": MIME[ext] || "application/octet-stream",
        "Content-Length": String(stat.size),
        "Access-Control-Allow-Origin": "*",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-cache",
      });
      if (method === "HEAD") {
        res.end();
        return;
      }
      const stream = fs.createReadStream(realFile);
      stream.on("error", () => {
        if (!res.headersSent) res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
        else res.destroy();
      });
      stream.pipe(res);
    } catch {
      res.writeHead(404, {
        "Content-Type": "text/plain; charset=utf-8",
        "Access-Control-Allow-Origin": "*",
      });
      res.end("Not Found");
    }
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  let port = 8095;
  let host = "127.0.0.1";
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--port" && args[i + 1]) port = Number(args[i + 1]);
    if (args[i] === "--host" && args[i + 1]) host = args[i + 1];
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    console.error(`Invalid port: ${port}`);
    process.exit(1);
  }
  const server = createStaticServer(ROOT);
  server.listen(port, host, () => {
    console.log(`FinLedger Guard Open Agentic Web serving at http://${host}:${port}/`);
  });
}
