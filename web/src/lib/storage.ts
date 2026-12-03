/**
 * Reads a `topolio.*` localStorage key. Values saved before the rename
 * live under `netsim.*`; the first read moves them to the new key.
 */
export function readStored(key: string): string | null {
  const value = localStorage.getItem(key);
  if (value !== null || !key.startsWith('topolio.')) return value;
  const oldKey = `netsim.${key.slice('topolio.'.length)}`;
  const old = localStorage.getItem(oldKey);
  if (old !== null) {
    try {
      localStorage.setItem(key, old);
      localStorage.removeItem(oldKey);
    } catch {
      /* best effort */
    }
  }
  return old;
}
