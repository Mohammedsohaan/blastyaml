export const MAX_SHARE_URL_BYTES = 8 * 1024;
export const SHARE_HASH_KEY = 'yaml';

export function isCompressionSupported(): boolean {
  return (
    typeof CompressionStream !== 'undefined' &&
    typeof DecompressionStream !== 'undefined'
  );
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  const base64 =
    typeof btoa === 'function'
      ? btoa(binary)
      : Buffer.from(bytes).toString('base64');
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(input: string): Uint8Array {
  const clean = input.trim().replace(/-/g, '+').replace(/_/g, '/');
  if (!clean) return new Uint8Array(0);
  const padLength = (4 - (clean.length % 4)) % 4;
  const padded = `${clean}${'='.repeat(padLength)}`;
  if (typeof atob === 'function') {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }
  return new Uint8Array(Buffer.from(padded, 'base64'));
}

async function readStreamBytes(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    if (value) {
      chunks.push(value);
      total += value.byteLength;
    }
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

export async function compressYamlToHash(yaml: string): Promise<{
  hash: string;
  encodedLength: number;
  tooLarge: boolean;
}> {
  if (!isCompressionSupported()) {
    throw new Error(
      'This browser does not support CompressionStream for shareable links.',
    );
  }
  const encoded = new TextEncoder().encode(yaml);
  const cs = new CompressionStream('gzip');
  const readPromise = readStreamBytes(cs.readable);
  const writer = cs.writable.getWriter();
  await writer.write(encoded);
  await writer.close();
  const compressed = await readPromise;
  const b64url = bytesToBase64Url(compressed);
  const hash = `#${SHARE_HASH_KEY}=${b64url}`;
  return {
    hash,
    encodedLength: b64url.length,
    tooLarge: hash.length > MAX_SHARE_URL_BYTES,
  };
}

export async function decompressHashToYaml(hash: string): Promise<string | null> {
  if (!hash || !hash.trim()) return null;
  const trimmed = hash.startsWith('#') ? hash.slice(1) : hash;
  const params = new URLSearchParams(trimmed);
  const payload = params.get(SHARE_HASH_KEY);
  if (!payload) return null;

  if (!isCompressionSupported()) {
    throw new Error(
      'This browser does not support DecompressionStream to open shared links.',
    );
  }

  const compressed = base64UrlToBytes(payload);
  if (compressed.byteLength === 0) return null;

  const ds = new DecompressionStream('gzip');
  const readPromise = readStreamBytes(ds.readable);
  const writer = ds.writable.getWriter();
  const copy = new Uint8Array(compressed.byteLength);
  copy.set(compressed);
  await writer.write(copy);
  await writer.close();
  const decompressed = await readPromise;
  return new TextDecoder().decode(decompressed);
}

export async function buildShareUrl(
  baseUrl: string,
  yaml: string,
): Promise<{
  url: string;
  hash: string;
  byteLength: number;
  tooLarge: boolean;
}> {
  const { hash } = await compressYamlToHash(yaml);
  const cleanBase = baseUrl.split('#')[0];
  const url = `${cleanBase}${hash}`;
  const byteLength = new TextEncoder().encode(url).byteLength;
  return {
    url,
    hash,
    byteLength,
    tooLarge: byteLength > MAX_SHARE_URL_BYTES,
  };
}
