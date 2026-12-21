/** Asynchronous storage for authenticated revocation Data, separate from keys. */
export interface RevocationStoreJS {
  /** Atomically insert: 1 = inserted, 0 = identical replay, -1 = conflict. */
  insert(name: Uint8Array, wire: Uint8Array): Promise<1 | 0 | -1>;
  get(name: Uint8Array): Promise<Uint8Array | undefined>;
  list(prefix: Uint8Array): Promise<Uint8Array[]>;
}
