const SAFE_SCHEMES = new Set(['http:', 'https:']);
const SCRIPT_CAPABLE_SCHEME_RE = /^\s*(javascript|vbscript|data|file|blob):/i;

/** True when the value uses a scheme that can run script or read local files. */
export function hasScriptCapableScheme(raw: string): boolean {
  return SCRIPT_CAPABLE_SCHEME_RE.test(raw.replace(/[\t\n\r]/g, ''));
}

/**
 * Returns the URL if it is an absolute http(s) URL or a same-origin path,
 * otherwise `undefined`.
 */
export function toSafeHref(raw: string | undefined | null): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const value = raw.trim();
  if (!value || hasScriptCapableScheme(value)) return undefined;
  if (value.startsWith('/') && !value.startsWith('/\\')) return value;
  try {
    const parsed = new URL(value);
    return SAFE_SCHEMES.has(parsed.protocol) ? value : undefined;
  } catch {
    return undefined;
  }
}
