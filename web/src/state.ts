// Application state: the vault file, the open vault, remotes, preferences, auto-lock.

import { ensureWriteAccess } from './filepick';
import { type Backing, idb } from './store';
import {
  absorbRemote,
  alone,
  type Backend,
  backendOf,
  describeRemote,
  localServer,
  type Outcome,
  type RemoteConfig,
  SyncError,
  syncOne,
} from './sync';
import { core, message, type Vault } from './wasm';

export interface Device {
  id: string;
  name: string;
}

export interface Prefs {
  lang: 'en' | 'de' | null;
  hideLock: boolean;
}

/** Sealed with the vault key: never readable while locked. */
interface LocalData {
  remotes: RemoteConfig[];
}

/** Preferences synced with the vault. */
export interface Settings {
  auto_lock_secs: number;
  clipboard_clear_secs: number;
}

/** How long an HOTP code waits for the remotes, in ms. A browser only lets a page copy a few
 *  seconds after the tap. */
const CODE_WAIT = 3000;

/** How long a sync under way when the vault is locked may still use it, in ms. */
const LOCKED_SYNC_WAIT = 30_000;

type Listener = () => void;

/** What a sync did with one remote. */
export interface SyncResult {
  name: string;
  result?: Outcome;
  error?: string;
}

/** What the user set up in a remote, without what each sync records. */
function setup(r: RemoteConfig): string {
  return JSON.stringify({ ...r, lastSync: 0, seenKey: '' });
}

/** `old` with what the user set up again, and what it recorded since the first time. */
function merged(old: RemoteConfig, again: RemoteConfig): RemoteConfig {
  // A file picked again is a new remote: finding it empty is no loss.
  const lastSync = again.kind === 'file' ? again.lastSync : old.lastSync;
  return { ...old, ...again, lastSync } as RemoteConfig;
}

/** Runs `fn` alone among the tabs of this browser: what it reads from the store is still there
 *  when it writes. */
function exclusive<T>(fn: () => Promise<T>): Promise<T> {
  return alone('otpx-vault', fn);
}

async function sameFile(a: FileSystemFileHandle, b: FileSystemFileHandle): Promise<boolean> {
  return a === b || (await a.isSameEntry?.(b)) === true;
}

function guessDeviceName(): string {
  const ua = navigator.userAgent;
  const os = /iPhone/.test(ua)
    ? 'iPhone'
    : /iPad/.test(ua)
      ? 'iPad'
      : /Android/.test(ua)
        ? 'Android'
        : /Mac/.test(ua)
          ? 'Mac'
          : /Windows/.test(ua)
            ? 'Windows'
            : 'Linux';
  const browser = /Edg\//.test(ua)
    ? 'Edge'
    : /Firefox\//.test(ua)
      ? 'Firefox'
      : /Chrome\//.test(ua)
        ? 'Chrome'
        : /Safari\//.test(ua)
          ? 'Safari'
          : 'browser';
  return `${browser} on ${os}`;
}

function randomId(): string {
  return [...crypto.getRandomValues(new Uint8Array(6))].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export class App {
  store: Backing = idb;
  file: string | null = null;
  vault: Vault | null = null;
  device: Device = { id: '', name: '' };
  prefs: Prefs = { lang: null, hideLock: false };
  remotes: RemoteConfig[] = [];
  /** Remotes received before the vault could be opened (device link, first fetch). */
  pending: RemoteConfig[] = [];
  /** File handles of `file` remotes (structured-cloned into IndexedDB). */
  files = new Map<string, FileSystemFileHandle>();
  /** The token of the `otpx web` process that served this page, if any. */
  localToken: string | null = null;
  syncing = false;
  /** Settles once the last sync is over. */
  private synced: Promise<void> = Promise.resolve();
  /** The new vault's recovery code is on screen and not confirmed yet. */
  recoveryPending = false;
  /** A remote holds the vault under a new key (password changed elsewhere): unlock it. */
  rekey: { name: string; remote: string; concurrent: boolean } | null = null;
  /** The remotes as last read or written: tells what this tab changed from what another one did. */
  private known = new Map<string, { setup: string; lastSync: number }>();
  /** Writes under way: a locked vault is freed after them. */
  private writes: Promise<unknown> = Promise.resolve();
  private syncAgain = false;
  private lastActivity = Date.now();
  lastError: string | null = null;
  /** File remotes found empty after holding the vault: left untouched until the user says to
   *  write this browser's vault to them (`overwriteEmptied`). */
  emptied = new Set<string>();
  private listeners = new Set<Listener>();
  private lockTimer: ReturnType<typeof setTimeout> | null = null;
  private syncTimer: ReturnType<typeof setTimeout> | null = null;

  on(fn: Listener): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  emit(): void {
    for (const fn of this.listeners) fn();
  }

  async boot(store: Backing = idb): Promise<void> {
    this.store = store;
    this.file = (await store.get<string>('vault')) ?? null;
    this.prefs = { ...this.prefs, ...((await store.get<Prefs>('prefs')) ?? {}) };
    // Two tabs opened at once are one device.
    await exclusive(async () => {
      const d = await store.get<Device>('device');
      this.device = d ?? { id: randomId(), name: guessDeviceName() };
      if (!d) await store.set('device', this.device);
    });
    this.files = (await store.get<Map<string, FileSystemFileHandle>>('handles')) ?? new Map();
  }

  /** Takes the `otpx web` link: the local vault becomes a remote, and the default vault when none is here. */
  async attachLocal(token: string): Promise<void> {
    this.localToken = token;
    try {
      const got = await localServer(token).fetch();
      if (got && !this.file && core.isVault(got.content)) await this.setFile(got.content);
    } catch (e) {
      this.lastError = message(e);
    }
  }

  /** Keeps a vault file brought from elsewhere, unless another tab stored one meanwhile. */
  async setFile(text: string): Promise<void> {
    await exclusive(async () => {
      const stored = (await this.store.get<string>('vault')) ?? null;
      this.file = stored === this.file ? text : stored;
      if (this.file === text) await this.store.set('vault', text);
    });
    this.emit();
  }

  async savePrefs(p: Partial<Prefs>): Promise<void> {
    await exclusive(async () => {
      this.prefs = { ...this.prefs, ...((await this.store.get<Prefs>('prefs')) ?? {}), ...p };
      await this.store.set('prefs', this.prefs);
    });
  }

  async saveDevice(name: string): Promise<void> {
    this.device = { ...this.device, name: name.trim() || this.device.name };
    await this.store.set('device', this.device);
  }

  /** The vault is open: load device-local data, adopt pending remotes, arm auto-lock. */
  async opened(vault: Vault): Promise<void> {
    this.vault = vault;
    this.remotes = this.pending;
    this.pending = [];
    this.known = new Map();
    await this.save(false);
    this.touch();
    this.emit();
    if (this.vault && this.allRemotes().length) void this.syncAll();
  }

  /** Takes what another tab stored since this one last read or wrote (call it under
   *  `exclusive`). False when `vault` must not be written: it was erased or replaced in another
   *  tab, or re-keyed there (the current password is asked then). `newer`: the re-keyed copy
   *  that password opened, whose key `vault` takes. */
  private async mergeStored(vault: Vault, newer?: Vault): Promise<boolean> {
    const stored = (await this.store.get<string>('vault')) ?? null;
    if (stored === this.file && !newer) return true;
    if (!stored || core.vaultId(stored) !== vault.id()) {
      this.file = stored;
      if (this.vault === vault) this.lock();
      return false;
    }
    if (newer) {
      // Under the old key or the new one, what is stored now is read before the key changes:
      // after that, a copy under a retired key is ignored.
      for (const v of [vault, newer]) {
        try {
          v.absorb(stored, Date.now());
        } catch (e) {
          if (!/^(key-changed|untrusted-key)/.test(message(e))) throw e;
        }
      }
      vault.absorbRotated(newer, Date.now(), this.device.id);
    }
    try {
      vault.absorb(stored, Date.now());
    } catch (e) {
      const m = message(e);
      if (m !== 'key-changed' && m !== 'key-changed-concurrent') throw e;
      this.rekey = { name: this.device.name, remote: stored, concurrent: m === 'key-changed-concurrent' };
      return false;
    }
    this.file = stored;
    return true;
  }

  /** `mine` with what another tab added, removed or changed in the stored remotes. `known` is the
   *  one `mine` goes with: a save that waits for the lock may be overtaken by another one. */
  private async mergeRemotes(
    vault: Vault,
    mine: RemoteConfig[],
    known: typeof this.known,
  ): Promise<RemoteConfig[]> {
    const sealed = await this.store.get<string>(`local:${vault.id()}`);
    let theirs: RemoteConfig[];
    try {
      theirs = sealed ? (JSON.parse(vault.openLocal(sealed)) as LocalData).remotes : [];
    } catch {
      return mine;
    }
    const changedHere = (r: RemoteConfig) => known.get(r.name)?.setup !== setup(r);
    const out: RemoteConfig[] = [];
    for (const r of theirs) {
      const own = mine.find((x) => x.name === r.name);
      const last = known.get(r.name);
      const synced = own && setup(own) === setup(r) && own.lastSync !== last?.lastSync;
      // Set up again (a device link): the stored one keeps its target, and what a write there
      // still has to be checked against.
      if (own && !last) out.push(describeRemote(own) === describeRemote(r) ? merged(r, own) : r);
      else if (own) out.push(synced || changedHere(own) ? own : r);
      else if (!last) out.push(r);
    }
    for (const r of mine) if (!theirs.some((x) => x.name === r.name) && changedHere(r)) out.push(r);
    return out;
  }

  private async writeRemotes(vault: Vault, remotes: RemoteConfig[]): Promise<void> {
    if (this.vault === vault) this.setRemotes(remotes);
    await this.store.set(...this.sealedRemotes(vault, remotes));
  }

  /** The key and the value the remotes are stored under. */
  private sealedRemotes(vault: Vault, remotes: RemoteConfig[]): [string, string] {
    const data: LocalData = { remotes };
    return [`local:${vault.id()}`, vault.sealLocal(JSON.stringify(data))];
  }

  private setRemotes(remotes: RemoteConfig[]): void {
    this.remotes = remotes;
    this.known = new Map(remotes.map((r) => [r.name, { setup: setup(r), lastSync: r.lastSync }]));
  }

  /** Runs `fn` on the open vault, up to date with the other tabs (and with the key of `newer`,
   *  see `mergeStored`). False when it did not run. */
  private async withStored(
    fn: (vault: Vault, remotes: RemoteConfig[]) => Promise<void> | void,
    newer?: Vault,
  ): Promise<boolean> {
    const vault = this.vault;
    if (!vault) return false;
    const { remotes: mine, known } = this;
    const run = exclusive(async () => {
      // The stored remotes may be sealed with the key that goes.
      const now = newer ? await this.mergeRemotes(vault, mine, known) : mine;
      if (!(await this.mergeStored(vault, newer))) return false;
      const remotes = await this.mergeRemotes(vault, now, known);
      // Another tab may have added a file: its remote is useless without its handle.
      this.files = (await this.store.get<typeof this.files>('handles')) ?? this.files;
      await fn(vault, remotes);
      return true;
    });
    this.writes = Promise.allSettled([this.writes, run]);
    return run;
  }

  /** Stores the remotes. */
  async saveLocal(): Promise<void> {
    await this.withStored((vault, remotes) => this.writeRemotes(vault, remotes));
  }

  /** Adds a remote, or gives the one of this name another token, and syncs. The name of another
   *  target is refused (`remote-taken`): that one may be the only place some changes are. A token
   *  that does not work never replaces the one a remote has. */
  async addRemote(r: RemoteConfig): Promise<SyncResult[]> {
    // The result of a sync under way would say nothing of this remote.
    while (this.syncing) await new Promise((done) => setTimeout(done, 100));
    const before: RemoteConfig[] = [];
    const change = (fn: (remotes: RemoteConfig[]) => RemoteConfig[]) =>
      this.withStored((vault, remotes) => this.writeRemotes(vault, fn(remotes)));
    const added = await change((remotes) => {
      const old = remotes.find((x) => x.name === r.name);
      if (old && describeRemote(old) !== describeRemote(r)) throw new SyncError('remote-taken');
      if (old) before.push(old);
      return [...remotes.filter((x) => x !== old), old ? merged(old, r) : r];
    });
    this.emit();
    if (!added) return [];
    const out = await this.syncAll();
    const [old] = before;
    if (old && 'token' in old && out.some((x) => x.name === r.name && x.error)) {
      const token = old.token;
      await change((remotes) =>
        remotes.map((x) => (x.name === r.name && 'token' in x ? { ...x, token } : x)),
      );
      this.emit();
    }
    return out;
  }

  /** Reads what another tab stored. Returns whether something changed. */
  async refresh(): Promise<boolean> {
    const before = this.file;
    if (this.vault) {
      await this.withStored((vault, remotes) => {
        if (this.vault === vault) this.setRemotes(remotes);
      });
    } else {
      this.file = (await this.store.get<string>('vault')) ?? null;
    }
    const changed = this.file !== before || this.rekey !== null;
    if (changed) this.emit();
    return changed;
  }

  /** Changes the stored file handles, with those other tabs stored meanwhile. */
  private async changeHandles<T>(fn: (files: typeof this.files) => Promise<T> | T): Promise<T> {
    return exclusive(async () => {
      const files = new Map(await this.store.get<typeof this.files>('handles'));
      const done = await fn(files);
      await this.store.set('handles', files);
      this.files = files;
      return done;
    });
  }

  /** Keeps the handle of a file to sync with. Returns the name of its remote: the name of the
   *  file, numbered when it is the one of another file. */
  async addHandle(handle: FileSystemFileHandle): Promise<string> {
    return this.changeHandles(async (files) => {
      let name = handle.name;
      for (let n = 2; ; n++) {
        const taken = files.get(name);
        if (!taken || (await sameFile(taken, handle))) break;
        name = `${handle.name} (${n})`;
      }
      files.set(name, handle);
      return name;
    });
  }

  async removeHandle(name: string): Promise<void> {
    await this.changeHandles((files) => files.delete(name));
  }

  /** Changes the synced settings `patch` holds, and only them: the others keep the value they
   *  have now, here or in another tab. */
  async saveSettings(patch: Partial<Settings>): Promise<void> {
    const change = (vault: Vault) => vault.setSettings(JSON.stringify(patch), Date.now(), this.device.id);
    // Not stored now (the key changed elsewhere): the change goes with the next save.
    if (!(await this.save(true, change)) && this.vault) change(this.vault);
  }

  /** Seals and stores the vault (and the device-local data, whose key follows the vault key),
   *  merged with what another tab stored; syncs a moment later when remotes exist. `change` is
   *  made on the merged vault. False when nothing was stored (see `mergeStored`). */
  async save(sync = true, change?: (vault: Vault) => void, newer?: Vault): Promise<boolean> {
    const done = await this.withStored(async (vault, remotes) => {
      change?.(vault);
      const sealed = vault.seal();
      this.file = sealed;
      if (this.vault === vault) this.setRemotes(remotes);
      // Together: under another key than the vault's, the remotes cannot be read any more.
      await this.store.setAll([['vault', sealed], this.sealedRemotes(vault, remotes)]);
    }, newer);
    if (done && sync && this.vault && this.allRemotes().length) {
      if (this.syncTimer) clearTimeout(this.syncTimer);
      this.syncTimer = setTimeout(() => void this.syncAll(), 800);
    }
    this.emit();
    return done;
  }

  /** Merges what every remote has now into `vault`, without writing there: all are asked at once.
   *  Returns the names of those that did not answer within `CODE_WAIT`. */
  private async pull(vault: Vault): Promise<string[]> {
    if (!this.allRemotes().length) return [];
    const late = new Promise<undefined>((done) => setTimeout(done, CODE_WAIT));
    const missed: string[] = [];
    await Promise.all(
      this.allRemotes().map(async (r) => {
        try {
          const got = await Promise.race([backendOf(r, this.files)?.fetch(), late]);
          if (got === undefined) missed.push(r.name);
          else if (got && this.vault === vault) absorbRemote(vault, got.content, Date.now);
        } catch {
          missed.push(r.name);
        }
      }),
    );
    return missed;
  }

  /** The current code of an HOTP account, its counter moved on: two tabs never give the same, nor
   *  two devices when their remote answers. `missed` gets the names of the remotes that did not:
   *  another device may have used that code. Null when the vault cannot be written now (see
   *  `mergeStored`). */
  async useHotp(id: string, missed?: (remotes: string[]) => void): Promise<string | null> {
    const names = this.vault ? await this.pull(this.vault) : [];
    if (names.length) missed?.(names);
    let code: string | null = null;
    const done = await this.save(false, (vault) => {
      code = vault.useHotp(id);
    });
    // At once: the page is often left, and locked, right after the copy.
    if (done && this.vault && this.allRemotes().length) void this.syncAll();
    return code;
  }

  /** Configured remotes plus the `otpx web` one. */
  allRemotes(): RemoteConfig[] {
    const list = [...this.remotes];
    if (this.localToken)
      list.unshift({ kind: 'local', name: 'otpx web', token: this.localToken, lastSync: 0 });
    return list;
  }

  /** Syncs with every remote; returns per-remote results. */
  async syncAll(): Promise<SyncResult[]> {
    const vault = this.vault;
    if (!vault) return [];
    if (this.syncing) {
      // A change made during a sync goes out right after it.
      this.syncAgain = true;
      return [];
    }
    this.syncing = true;
    let over = () => {};
    this.synced = new Promise((done) => {
      over = done;
    });
    this.lastError = null;
    this.emit();
    const out: SyncResult[] = [];
    try {
      for (const r of this.allRemotes()) {
        const b: Backend | null = backendOf(r, this.files);
        if (!b) {
          out.push({ name: r.name, error: 'file access not granted' });
          continue;
        }
        try {
          if (r.kind === 'file') await ensureWriteAccess(this.files.get(r.name));
          const result = await syncOne(vault, b, this.device.name, Date.now, {
            since: r.kind === 'gist' ? r.unverified : undefined,
            save: (since) => this.saveUnverified(vault, r.name, since),
          });
          out.push({ name: r.name, result });
          this.emptied.delete(r.name);
          const kept = this.remotes.find((x) => x.name === r.name);
          if (kept && this.vault === vault) {
            kept.lastSync = Date.now();
            kept.seenKey = vault.keyId();
          }
        } catch (e) {
          if (this.vault !== vault) {
            // Locked meanwhile: the next sync after an unlock says what is wrong.
            out.push({ name: r.name, error: message(e) });
            continue;
          }
          if (e instanceof SyncError && e.message.startsWith('key-changed') && e.remote) {
            const concurrent = e.message === 'key-changed-concurrent';
            // That remote already held our key: a re-key endorsed only by an older key is not
            // concurrent with ours, it is what an old-password forgery looks like.
            if (concurrent && r.seenKey === vault.keyId()) {
              out.push({ name: r.name, error: 'untrusted-key' });
              this.lastError = `${r.name}: untrusted-key`;
              continue;
            }
            this.rekey = { name: r.name, remote: e.remote, concurrent };
            out.push({ name: r.name, error: 'key-changed' });
            break;
          }
          if (e instanceof SyncError && e.message === 'file-emptied') this.emptied.add(r.name);
          const m =
            e instanceof SyncError &&
            (e.message === 'other-vault' || e.message === 'untrusted-key' || e.message === 'file-emptied')
              ? e.message
              : message(e);
          out.push({ name: r.name, error: m });
          this.lastError = `${r.name}: ${m}`;
        }
      }
      if (this.vault === vault) await this.save(false);
    } finally {
      this.syncing = false;
      over();
      this.emit();
    }
    if (this.syncAgain && this.vault) {
      this.syncAgain = false;
      void this.syncAll();
    }
    return out;
  }

  /** Records what a write on a gist still has to be checked against, before it is made. */
  private async saveUnverified(vault: Vault, name: string, since?: string): Promise<void> {
    if (this.vault !== vault) {
      // Locked meanwhile: it cannot be recorded, so that write is not made.
      if (since !== undefined) throw new Error('locked');
      return;
    }
    const r = this.remotes.find((x) => x.name === name);
    if (r?.kind !== 'gist' || r.unverified === since) return;
    if (since === undefined) delete r.unverified;
    else r.unverified = since;
    await this.saveLocal();
  }

  /** The user chose to write this browser's vault to a file remote found empty: it is synced
   *  as a new remote (whatever the file holds by then is still merged first). */
  async overwriteEmptied(name: string): Promise<SyncResult[]> {
    const r = this.remotes.find((x) => x.name === name);
    if (r?.kind !== 'file' || !this.emptied.has(name)) return [];
    r.lastSync = 0;
    this.emptied.delete(name);
    await this.saveLocal();
    this.emit();
    return this.syncAll();
  }

  /** Changes who can open the vault, which rotates its key: a copy under the old key is not read
   *  again. What other devices pushed is taken first (it would otherwise wait until they sync
   *  again). What other tabs stored is merged, `change` made and the result stored in one step,
   *  so nothing they save in between is lost. Throws `vault-changed` when it was not done. */
  async rotate<T>(change: (vault: Vault) => T): Promise<T> {
    await this.refresh();
    if (this.vault && this.allRemotes().length) await this.syncAll();
    const out: T[] = [];
    const done = await this.save(true, (vault) => {
      out.push(change(vault));
    });
    if (!done) throw new Error('vault-changed');
    return out[0] as T;
  }

  /** The vault was re-keyed elsewhere: this browser's copy takes the key of `newer` (the remote,
   *  unlocked with the current password), and keeps its own entries and slots. */
  async adoptRekeyed(newer: Vault): Promise<void> {
    if (!this.vault) return;
    const asked = this.rekey;
    this.rekey = null;
    try {
      await this.save(false, undefined, newer);
    } catch (e) {
      this.rekey = asked;
      throw e;
    } finally {
      newer.free();
    }
    this.touch();
    this.emit();
    void this.syncAll();
  }

  private lockAfterMs(): number {
    if (!this.vault) return 0;
    const secs = (JSON.parse(this.vault.settings()) as { auto_lock_secs: number }).auto_lock_secs;
    return Math.max(30, secs) * 1000;
  }

  /** Restarts the inactivity timer. */
  touch(): void {
    if (!this.vault) return;
    this.lastActivity = Date.now();
    if (this.lockTimer) clearTimeout(this.lockTimer);
    this.lockTimer = setTimeout(() => this.checkIdle(), this.lockAfterMs());
  }

  /** Locks when the idle time passed: timers are throttled in background tabs and stop
   *  during sleep, so the wall clock decides (also checked when the page comes back). */
  checkIdle(): void {
    if (!this.vault) return;
    const left = this.lastActivity + this.lockAfterMs() - Date.now();
    if (left <= 0) {
      this.lock('auto');
    } else {
      if (this.lockTimer) clearTimeout(this.lockTimer);
      this.lockTimer = setTimeout(() => this.checkIdle(), left);
    }
  }

  lockReason: 'auto' | 'user' | null = null;

  lock(reason: 'auto' | 'user' = 'user'): void {
    if (this.lockTimer) clearTimeout(this.lockTimer);
    if (this.syncTimer) clearTimeout(this.syncTimer);
    const vault = this.vault;
    this.vault = null;
    if (vault) {
      // A sync under way still needs the vault, or what it was sending stays here (a used HOTP
      // counter, say): it ends first, unless the network hangs.
      const late = new Promise<void>((done) => setTimeout(done, LOCKED_SYNC_WAIT));
      void Promise.all([this.writes, Promise.race([this.synced, late])]).then(() => vault.free());
    }
    this.remotes = [];
    this.rekey = null;
    this.emptied.clear();
    this.lockReason = reason;
    this.emit();
  }

  /** Erases everything this browser holds. */
  async forget(): Promise<void> {
    this.lock();
    await this.writes;
    await exclusive(() => this.store.clear());
    this.file = null;
    this.files = new Map();
    this.emit();
  }
}

export const app = new App();
