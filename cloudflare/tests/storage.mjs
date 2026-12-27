export function storage() {
  const rows = new Map(), records = new Map();
  return {
    rows, records, COOKIE_ENCRYPTION_KEY: "test",
    OAUTH_KV: { get: k => rows.get(k), delete: k => rows.delete(k) },
    PROFILES: { getByName: key => ({
      read: () => records.get(key),
      replace(revision, ciphertext) {
        if ((records.get(key)?.revision ?? 0) !== revision) return false;
        records.set(key, { revision: revision + 1, ciphertext });
        return true;
      },
    }) },
  };
}
