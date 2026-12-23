// Sync backends and the sync loop. The merge itself is the core's (`Vault.absorb`), the
// same code the CLI runs, so a browser and a terminal never disagree.

import { core, type Vault } from './wasm';

export type Fetched = { content: string; version: string } | null;
export type Pushed = { version: string } | 'conflict';

export interface Backend {
  fetch(): Promise<Fetched>;
  push(content: string, base: string | null, message: string): Promise<Pushed>;
  /** Only without conditional writes (gists): a push may replace a version nobody read. */
  history?: {
    /** The current version, whether it has the vault file or not. */
    current(): Promise<string>;
    /** The versions written after `base`, oldest first. */
    since(base: string): Promise<string[]>;
    /** The vault file at a version, null when it had none. */
    at(version: string): Promise<string | null>;
  };
}

/** Keeps the version a push started from until what it replaced is merged, even when the page
 *  closes in between: `save` is called before the push, then with nothing once all is merged. */
export interface Unverified {
  since: string | undefined;
  save(since?: string): Promise<void>;
}

/** Runs `fn` alone among the tabs of this browser. */
export async function alone<T>(name: string, fn: () => Promise<T>): Promise<T> {
  const locks = (globalThis.navigator as (Navigator & { locks?: LockManager }) | undefined)?.locks;
  return locks ? locks.request(name, fn) : fn();
}

export type RemoteConfig =
  | {
      kind: 'github';
      name: string;
      repo: string;
      path: string;
      branch: string;
      token: string;
      lastSync: number;
      seenKey?: string;
    }
  | {
      kind: 'gist';
      name: string;
      id: string;
      file: string;
      token: string;
      lastSync: number;
      seenKey?: string;
      /** What a write of this browser replaced is not merged yet (see `Unverified`). */
      unverified?: string;
    }
  | { kind: 'local'; name: string; token: string; lastSync: number; seenKey?: string }
  | { kind: 'file'; name: string; lastSync: number; seenKey?: string };

export class SyncError extends Error {
  constructor(
    message: string,
    readonly status = 0,
    /** For `key-changed`: the remote file, to unlock with the current password. */
    readonly remote?: string,
  ) {
    super(message);
  }
}

const API = 'https://api.github.com';

function b64encode(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

function b64decode(b64: string): string {
  const bin = atob(b64.replace(/\s/g, ''));
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

async function gh(token: string, url: string, init: RequestInit = {}): Promise<Response> {
  let resp: Response;
  try {
    resp = await fetch(url, {
      ...init,
      cache: 'no-store',
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${token}`,
        'X-GitHub-Api-Version': '2022-11-28',
        ...(init.body ? { 'Content-Type': 'application/json' } : {}),
        ...(init.headers as Record<string, string> | undefined),
      },
    });
  } catch {
    throw new SyncError('GitHub unreachable');
  }
  return resp;
}

async function failure(what: string, r: Response): Promise<SyncError> {
  let msg = '';
  try {
    msg = ((await r.json()) as { message?: string }).message ?? '';
  } catch {
    /* not JSON */
  }
  const hint =
    r.status === 401
      ? ' (token refused: expired or revoked?)'
      : r.status === 403
        ? ' (token lacks access)'
        : r.status === 404
          ? ' (not found, or the token cannot see it)'
          : '';
  return new SyncError(`${what}: HTTP ${r.status} ${msg}${hint}`.trim(), r.status);
}

function enc(path: string): string {
  return path
    .replace(/^\/+/, '')
    .split('/')
    .map((s) => encodeURIComponent(s))
    .join('/');
}

export function githubRepo(token: string, repo: string, path: string, branch: string, api = API): Backend {
  const url = `${api}/repos/${repo}/contents/${enc(path)}`;
  return {
    async fetch() {
      const r = await gh(token, branch ? `${url}?ref=${encodeURIComponent(branch)}` : url);
      if (r.status === 404) {
        const repoCheck = await gh(token, `${api}/repos/${repo}`);
        if (repoCheck.ok) return null;
        throw await failure(repo, repoCheck);
      }
      if (!r.ok) throw await failure(repo, r);
      const v = (await r.json()) as { sha: string; content?: string; download_url?: string };
      let content = v.content ? b64decode(v.content) : '';
      if (!content) {
        const raw = await gh(token, branch ? `${url}?ref=${encodeURIComponent(branch)}` : url, {
          headers: { Accept: 'application/vnd.github.raw+json' },
        });
        // An error page is not the vault.
        if (!raw.ok) throw await failure(repo, raw);
        content = await raw.text();
      }
      return { content, version: v.sha };
    },
    async push(content, base, message) {
      const body: Record<string, string> = { message, content: b64encode(content) };
      if (base) body.sha = base;
      if (branch) body.branch = branch;
      const r = await gh(token, url, { method: 'PUT', body: JSON.stringify(body) });
      if (r.status === 409 || r.status === 422) return 'conflict';
      if (!r.ok) throw await failure(repo, r);
      const v = (await r.json()) as { content: { sha: string } };
      return { version: v.content.sha };
    },
  };
}

interface Gist {
  /** Newest first. */
  history: { version: string }[];
  files: Record<string, { content?: string; truncated?: boolean; raw_url?: string } | null>;
}

export function gist(token: string, id: string, file: string, api = API): Backend {
  const get = async <T>(path = ''): Promise<T> => {
    const r = await gh(token, `${api}/gists/${id}${path}`);
    if (!r.ok) throw await failure(`gist ${id}`, r);
    return (await r.json()) as T;
  };
  const read = (revision = '') => get<Gist>(revision && `/${encodeURIComponent(revision)}`);
  const contentOf = async (v: Gist): Promise<string | null> => {
    const f = v.files[file];
    if (!f) return null;
    if (f.truncated) {
      const raw = await fetch(f.raw_url ?? '').catch(() => null);
      if (!raw?.ok) throw new SyncError(`gist ${id}: cannot read ${file}`, raw?.status ?? 0);
      return raw.text();
    }
    if (typeof f.content !== 'string') throw new SyncError(`gist ${id}: ${file} came without its content`);
    return f.content;
  };
  return {
    async fetch() {
      const v = await read();
      const content = await contentOf(v);
      return content === null ? null : { content, version: v.history[0]?.version ?? '' };
    },
    async push(content, base) {
      // No conditional write on gists: check the revision right before writing. What still gets
      // in between is found in the history.
      const v = await read();
      const current = v.history[0]?.version ?? '';
      if ((base === null && v.files[file]) || (base !== null && base !== current)) return 'conflict';
      const r = await gh(token, `${api}/gists/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ files: { [file]: { content } } }),
      });
      if (!r.ok) throw await failure(`gist ${id}`, r);
      const after = (await r.json()) as Gist;
      // Another write right after this one may be the current revision already.
      const ours = after.files[file]?.content === content;
      return { version: ours ? (after.history[0]?.version ?? '') : '' };
    },
    history: {
      current: async () => (await read()).history[0]?.version ?? '',
      async since(base) {
        const newer = (await read()).history.map((x) => x.version);
        // The gist itself lists its last revisions only.
        for (let page = 1; page <= 10 && newer.length && !newer.includes(base); page++) {
          const more = await get<{ version: string }[]>(`/commits?per_page=100&page=${page}`);
          for (const x of more) if (!newer.includes(x.version)) newer.push(x.version);
          if (more.length < 100) break;
        }
        const i = newer.indexOf(base);
        return (i < 0 ? newer : newer.slice(0, i)).reverse();
      },
      at: async (version) => contentOf(await read(version)),
    },
  };
}

export async function createGist(token: string, file: string, api = API): Promise<string> {
  const r = await gh(token, `${api}/gists`, {
    method: 'POST',
    body: JSON.stringify({
      description: 'otpx vault (encrypted)',
      public: false,
      files: {
        [`${file}.README`]: { content: 'otpx vault: the encrypted vault is the other file of this gist.\n' },
      },
    }),
  });
  if (r.status !== 201) throw await failure('creating the gist', r);
  return ((await r.json()) as { id: string }).id;
}

/** The vault of the `otpx web` process that served this page. */
export function localServer(token: string, base = ''): Backend {
  const headers = { 'X-Otpx-Token': token, 'Content-Type': 'application/json' };
  return {
    async fetch() {
      const r = await fetch(`${base}/api/vault`, { headers, cache: 'no-store' });
      if (r.status === 404) return null;
      if (!r.ok) throw new SyncError(`otpx web: HTTP ${r.status}`, r.status);
      return (await r.json()) as { content: string; version: string };
    },
    async push(content, baseVersion) {
      const r = await fetch(`${base}/api/vault`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({ content, version: baseVersion }),
      });
      if (r.status === 409) return 'conflict';
      if (!r.ok) throw new SyncError(`otpx web: HTTP ${r.status}`, r.status);
      return (await r.json()) as { version: string };
    },
  };
}

/** The version of a file's content: its SHA-256, through pqbox in the core. */
function digest(text: string): string {
  return core.contentVersion(text);
}

/** A file picked with the File System Access API (Chromium). `held`: the file held the vault at
 *  a past sync, so finding it empty is a loss (truncated, emptied by a cloud client, replaced),
 *  not a new remote: `file-emptied` is thrown and nothing is written. */
export function fileHandle(handle: FileSystemFileHandle, held = false): Backend {
  return {
    async fetch() {
      const text = await (await handle.getFile()).text();
      if (!text.trim()) {
        if (held) throw new SyncError('file-emptied');
        return null;
      }
      return { content: text, version: digest(text) };
    },
    push(content, base) {
      const current = async () => {
        const text = await (await handle.getFile()).text();
        return text.trim() ? digest(text) : null;
      };
      return alone('otpx-file', async () => {
        if ((await current()) !== base) return 'conflict';
        // The file changes on close: what another program wrote meanwhile is not replaced.
        const w = await handle.createWritable();
        try {
          await w.write(content);
          if ((await current()) !== base) {
            await w.abort();
            return 'conflict';
          }
        } catch (e) {
          await w.abort().catch(() => undefined);
          throw e;
        }
        await w.close();
        const version = digest(content);
        return (await current()) === version ? { version } : 'conflict';
      });
    },
  };
}

export type Outcome = 'up' | 'pushed' | 'pulled' | 'merged';

/** Merges a remote copy into `vault`: `changed` when it brought something, `differs` when the
 *  remote needs the merged result. */
export function absorbRemote(
  vault: Vault,
  content: string,
  now: () => number,
): { changed: boolean; differs: boolean } {
  try {
    return JSON.parse(vault.absorb(content, now())) as { changed: boolean; differs: boolean };
  } catch (e) {
    const m = e instanceof Error ? e.message : String(e);
    if (m.startsWith('other-vault')) throw new SyncError('other-vault');
    if (m === 'key-changed' || m === 'key-changed-concurrent') throw new SyncError(m, 0, content);
    if (m === 'untrusted-key') throw new SyncError('untrusted-key');
    throw new SyncError(m);
  }
}

/** What one sync did. */
function outcome(pulled: boolean, pushed: boolean): Outcome {
  if (pulled) return pushed ? 'merged' : 'pulled';
  return pushed ? 'pushed' : 'up';
}

/** Syncs `vault` with one backend: fetch, merge, write back only if unchanged meanwhile. Where
 *  writes are not conditional, what each write replaced is merged before the sync succeeds.
 *  Throws `key-changed` (with the remote file) when the vault was re-keyed elsewhere. */
export async function syncOne(
  vault: Vault,
  backend: Backend,
  device: string,
  now = Date.now,
  unverified?: Unverified,
): Promise<Outcome> {
  let pulled = false;
  let pushed = false;
  let unseen = false;
  // Another device's write was merged since the last push: it has to go up again.
  let others = false;
  let since = backend.history ? unverified?.since : undefined;
  /** What this sync wrote last, and the versions that are merged or its own. */
  let ours: { version: string; content: string } | null = null;
  const known = new Set<string>();
  for (let attempt = 0; attempt < 6; attempt++) {
    if (attempt > 0) await new Promise((r) => setTimeout(r, 150 * attempt));
    if (backend.history && since !== undefined) {
      let seen = false;
      for (const v of await backend.history.since(since)) {
        const content = known.has(v) ? null : await backend.history.at(v);
        if (content !== null && content === ours?.content) {
          seen = true;
        } else if (content !== null) {
          others = true;
          if (absorbRemote(vault, content, now).changed) pulled = true;
        }
        if (v === ours?.version) seen = true;
        known.add(v);
      }
      // Not listed yet: nothing shows what this write replaced.
      unseen = pushed && !seen;
      if (unseen) continue;
      if (pushed && !others) {
        await unverified?.save();
        return outcome(pulled, pushed);
      }
    }
    const remote = await backend.fetch();
    let base: string | null = null;
    if (remote) {
      const res = absorbRemote(vault, remote.content, now);
      if (res.changed) pulled = true;
      if (!res.differs) {
        if (since !== undefined) await unverified?.save();
        return outcome(pulled, pushed);
      }
      base = remote.version;
    }
    const content = vault.seal();
    if (backend.history && since === undefined) {
      // No vault there: what an older revision may have had was taken away on purpose.
      since = base ?? (await backend.history.current());
      await unverified?.save(since);
    }
    const done = await backend.push(content, base, `otpx: sync from ${device}`);
    if (done === 'conflict') continue;
    pushed = true;
    others = false;
    if (since === undefined) return outcome(pulled, pushed);
    ours = { version: done.version, content };
  }
  throw new SyncError(
    unseen
      ? 'the remote does not show what this sync wrote, so it cannot tell what it replaced; try again'
      : 'the remote kept changing during the sync; try again',
  );
}

/** Builds the backend of a configured remote. */
export function backendOf(r: RemoteConfig, files: Map<string, FileSystemFileHandle>): Backend | null {
  switch (r.kind) {
    case 'github':
      return githubRepo(r.token, r.repo, r.path, r.branch);
    case 'gist':
      return gist(r.token, r.id, r.file);
    case 'local':
      return localServer(r.token);
    case 'file': {
      const h = files.get(r.name);
      return h ? fileHandle(h, r.lastSync > 0) : null;
    }
  }
}

/** One line describing a remote. */
export function describeRemote(r: RemoteConfig): string {
  switch (r.kind) {
    case 'github':
      return `${r.repo}${r.branch ? `@${r.branch}` : ''}:${r.path}`;
    case 'gist':
      return `gist ${r.id}/${r.file}`;
    case 'local':
      return 'otpx web';
    case 'file':
      return r.name;
  }
}

/** Remotes from a CLI device link (`otpx link`): GitHub repos and gists; folders stay on that machine. */
export function fromDeviceSetup(device: unknown): { remotes: RemoteConfig[]; skipped: string[] } {
  const d = device as { remotes?: Record<string, unknown>[]; tokens?: [string, string][] };
  const tokens = new Map(d.tokens ?? []);
  const remotes: RemoteConfig[] = [];
  const skipped: string[] = [];
  for (const r of d.remotes ?? []) {
    const name = String(r.name ?? '');
    const token = tokens.get(name) ?? '';
    if (r.kind === 'github') {
      remotes.push({
        kind: 'github',
        name,
        repo: String(r.repo),
        path: String(r.path ?? 'vault.otpx'),
        branch: String(r.branch ?? ''),
        token,
        lastSync: 0,
      });
    } else if (r.kind === 'gist') {
      remotes.push({
        kind: 'gist',
        name,
        id: String(r.id),
        file: String(r.file ?? 'vault.otpx'),
        token,
        lastSync: 0,
      });
    } else {
      skipped.push(name);
    }
  }
  return { remotes, skipped };
}
