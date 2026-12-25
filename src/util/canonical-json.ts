/**
 * Deterministic JSON serialization used by the audit hash chain.
 * Object keys are sorted lexicographically at every level, arrays keep order,
 * and undefined properties are omitted (matching JSON.stringify semantics).
 */
export function canonicalJson(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item === undefined ? null : item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((key) => obj[key] !== undefined)
    .sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(obj[key])}`).join(',')}}`;
}

/**
 * Normalizes a JSON-compatible value through a JSON round trip so values loaded from
 * PostgreSQL JSONB hash identically to values supplied by the application.
 */
export function normalizeJsonValue<T>(value: T): T {
  return JSON.parse(JSON.stringify(value === undefined ? null : value)) as T;
}
