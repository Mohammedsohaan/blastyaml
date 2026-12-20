import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

const OUT_DIR = path.resolve(process.cwd(), 'out');
const PORT = Number(process.env.PORT ?? 4173);

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.png': 'image/png',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
};

function isWithinOutDir(targetPath) {
  const rel = path.relative(OUT_DIR, targetPath);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

function resolveStaticFile(urlPath) {
  let cleanPath;
  try {
    cleanPath = decodeURIComponent(urlPath.split('?')[0]);
  } catch {
    return null;
  }

  const normalized = path.posix.normalize(cleanPath);
  const rel = normalized.replace(/^\/+/, '');
  const candidate = path.resolve(OUT_DIR, rel);

  if (candidate !== OUT_DIR && !isWithinOutDir(candidate)) {
    return null;
  }

  if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
    return candidate;
  }

  if (normalized === '/' || normalized === '') {
    const idx = path.join(OUT_DIR, 'index.html');
    return fs.existsSync(idx) ? idx : null;
  }

  const trimmed = rel.replace(/\/+$/, '');
  const htmlCandidate = path.resolve(OUT_DIR, `${trimmed}.html`);
  if (
    isWithinOutDir(htmlCandidate) &&
    fs.existsSync(htmlCandidate) &&
    fs.statSync(htmlCandidate).isFile()
  ) {
    return htmlCandidate;
  }

  const dirIndex = path.resolve(OUT_DIR, trimmed, 'index.html');
  if (
    isWithinOutDir(dirIndex) &&
    fs.existsSync(dirIndex) &&
    fs.statSync(dirIndex).isFile()
  ) {
    return dirIndex;
  }

  return null;
}

const server = http.createServer((req, res) => {
  const filePath = resolveStaticFile(req.url ?? '/');
  if (!filePath) {
    const notFound = path.join(OUT_DIR, '404.html');
    res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
    if (fs.existsSync(notFound)) {
      fs.createReadStream(notFound).pipe(res);
    } else {
      res.end('Not Found');
    }
    return;
  }

  const ext = path.extname(filePath).toLowerCase();
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream',
  });
  fs.createReadStream(filePath).pipe(res);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`BlastYAML static server listening on http://127.0.0.1:${PORT}`);
});
