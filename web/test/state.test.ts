import { afterEach, expect, test } from 'bun:test';
import { App } from '../src/state';
import { type Backing, memory } from '../src/store';
import type { RemoteConfig } from '../src/sync';
import { core } from './core';

// The locks of a browser, which Bun does not have.
const queues = new Map<string, Promise<unknown>>();
Object.defineProperty(navigator, 'locks', {
  configurable: true,
  value: {
    request<T>(name: string, fn: () => Promise<T>): Promise<T> {
      const run = (queues.get(name) ?? Promise.resolve()).then(fn, fn);
      queues.set(name, run);
      return run;
    },
  },
});

const GH = 'otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub';
const AWS = 'otpauth://totp/AWS:root?secret=GEZDGNBVGY3TQOJQ&issuer=AWS';
const BANK = 'otpauth://hotp/Bank:a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0&issuer=Bank';

/** A tab of the same browser: its own state, the shared store. */
async function tab(store: Backing, password = 'pw'): Promise<App> {
  const a = new App();
  await a.boot(store);
  if (a.file) await a.opened(core.Vault.unlockPassword(a.file, password));
  return a;
}

async function twoTabs(): Promise<{ store: Backing; a: App; b: App }> {
  const store = memory();
  const a = await tab(store);
  await a.opened(core.Vault.create('pw', Date.now(), 'x'));
  return { store, a, b: await tab(store) };
}

async function add(a: App, uri: string): Promise<void> {
  a.vault?.addText(uri, Date.now(), a.device.id);
  await a.save();
}

async function stored(store: Backing, password = 'pw'): Promise<string[]> {
  const v = core.Vault.unlockPassword((await store.get<string>('vault')) ?? '', password);
  return (JSON.parse(v.entries()) as { issuer: string }[]).map((e) => e.issuer).sort();
}

async function storedRemotes(store: Backing): Promise<RemoteConfig[]> {
  const v = core.Vault.unlockPassword((await store.get<string>('vault')) ?? '', 'pw');
  return JSON.parse(v.openLocal((await store.get<string>(`local:${v.id()}`)) ?? '')).remotes;
}

/** A browser that dies after its next write in `store`. */
function dying(store: Backing): Backing {
  let dead = false;
  const last = async (write: () => Promise<void>) => {
    if (dead) throw new Error('dead');
    dead = true;
    await write();
  };
  return {
    ...store,
    set: (k, v) => last(() => store.set(k, v)),
    setAll: (all) => last(() => store.setAll(all)),
  };
}

const github = (name: string) =>
  ({ kind: 'github', name, repo: 'me/v', path: 'v', branch: '', token: 't', lastSync: 0 }) as const;

test('two tabs keep what each other saved', async () => {
  const { store, a, b } = await twoTabs();
  await add(a, GH);
  await add(b, AWS);
  expect(await stored(store)).toEqual(['AWS', 'GitHub']);
  await a.refresh();
  expect(JSON.parse(a.vault?.entries() ?? '[]')).toHaveLength(2);
  // A deletion in one tab is not undone by the other.
  const gh = (JSON.parse(b.vault?.entries() ?? '[]') as { id: string; issuer: string }[]).find(
    (e) => e.issuer === 'GitHub',
  );
  b.vault?.remove(gh?.id ?? '', Date.now(), b.device.id);
  await b.save();
  await a.save();
  expect(await stored(store)).toEqual(['AWS']);
});

test('two tabs never use the same HOTP code', async () => {
  const { a, b } = await twoTabs();
  await add(a, BANK);
  await b.refresh();
  const id = (JSON.parse(a.vault?.entries() ?? '[]') as { id: string }[])[0]?.id ?? '';
  const codes = [await a.useHotp(id), await b.useHotp(id), await a.useHotp(id)];
  expect(codes).toEqual(['755224', '287082', '359152']);
});

test('a remote added in one tab survives a save in another, a removed one stays removed', async () => {
  const { store, a, b } = await twoTabs();
  a.remotes.push(github('one'));
  await a.saveLocal();
  await add(b, GH);
  b.remotes.push(github('two'));
  await b.saveLocal();
  a.remotes = a.remotes.filter((r) => r.name !== 'one');
  await a.saveLocal();
  await b.saveLocal();
  expect((await tab(store)).remotes.map((r) => r.name)).toEqual(['two']);
});

test('a password changed in one tab is not reverted by the other', async () => {
  const { store, a, b } = await twoTabs();
  await add(a, GH);
  a.vault?.setPassword('new', Date.now(), a.device.id);
  await a.save();
  b.vault?.addText(AWS, Date.now(), b.device.id);
  await b.save();
  // The other tab asks for the current password, then both changes are there.
  expect(b.rekey?.remote).toBe((await store.get<string>('vault')) ?? '');
  await b.adoptRekeyed(core.Vault.unlockPassword(b.rekey?.remote ?? '', 'new'));
  expect(b.rekey).toBeNull();
  expect(await stored(store, 'new')).toEqual(['AWS', 'GitHub']);
});

test('an account saved in one tab while another changes the password is kept', async () => {
  const { store, a, b } = await twoTabs();
  await add(a, GH);
  // The other tab saves between what this one reads and what it writes.
  await Promise.all([a.rotate((v) => v.setPassword('new', Date.now(), a.device.id)), add(b, AWS)]);
  if (b.rekey) await b.adoptRekeyed(core.Vault.unlockPassword(b.rekey.remote, 'new'));
  expect(await stored(store, 'new')).toEqual(['AWS', 'GitHub']);
  // A change that could not be stored is not said to be made.
  const c = await tab(store, 'new');
  await a.rotate((v) => v.setPassword('newer', Date.now(), a.device.id));
  await expect(c.rotate((v) => v.resetRecovery(Date.now(), c.device.id))).rejects.toThrow('vault-changed');
  expect(await stored(store, 'newer')).toEqual(['AWS', 'GitHub']);
});

test('a browser that dies while the key changes keeps its remotes', async () => {
  const { store, a } = await twoTabs();
  a.remotes.push(github('one'));
  await a.saveLocal();
  offline();
  const change = a.rotate((v) => {
    a.store = dying(store);
    v.setPassword('new', Date.now(), a.device.id);
  });
  await change.catch(() => undefined);
  a.lock();
  const sealed = (await store.get<string>('vault')) ?? '';
  const b = await tab(store, opens(sealed, 'new') ? 'new' : 'pw');
  expect(b.remotes.map((r) => r.name)).toEqual(['one']);
  b.lock();
});

function opens(file: string, password: string): boolean {
  try {
    core.Vault.unlockPassword(file, password).free();
    return true;
  } catch {
    return false;
  }
}

test('an account saved in one tab before another takes the new key is kept', async () => {
  const { store, a, b } = await twoTabs();
  offline();
  await add(a, GH);
  await b.refresh();
  // Another device changed the password; this tab got its copy from a remote.
  const device = core.Vault.unlockPassword(b.file ?? '', 'pw');
  device.setPassword('new', Date.now(), 'other');
  b.rekey = { name: 'github', remote: device.seal(), concurrent: false };
  a.remotes.push(github('one'));
  a.vault?.addText(AWS, Date.now(), a.device.id);
  await a.save(false);
  await b.adoptRekeyed(core.Vault.unlockPassword(b.rekey.remote, 'new'));
  expect(await stored(store, 'new')).toEqual(['AWS', 'GitHub']);
  expect((await tab(store, 'new')).remotes.map((r) => r.name)).toEqual(['one']);
});

test('a vault erased or replaced in one tab is not written back by the other', async () => {
  const { store, a, b } = await twoTabs();
  await a.forget();
  await add(b, GH);
  expect(await store.get('vault')).toBeUndefined();
  expect([b.vault, b.file]).toEqual([null, null]);
  const c = await tab(store);
  await c.opened(core.Vault.create('pw', Date.now(), 'x'));
  await add(c, AWS);
  await b.refresh();
  expect(b.file).toBe((await store.get<string>('vault')) ?? '');
  // A tab still on the welcome page does not overwrite a vault created meanwhile.
  const d = new App();
  d.store = store;
  await d.opened(core.Vault.create('other', Date.now(), 'x'));
  expect(await stored(store)).toEqual(['AWS']);
  expect(d.vault).toBeNull();
});

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

function offline(): void {
  globalThis.fetch = (async () => {
    throw new TypeError('offline');
  }) as unknown as typeof fetch;
}

/** GitHub holding `content` in every file; only the token `works` can write there. */
function githubWith(content: string, works: string) {
  const gh = { content, writes: 0 };
  globalThis.fetch = (async (_url: string, init: RequestInit = {}) => {
    const token = new Headers(init.headers).get('Authorization');
    if (init.method === 'PUT') {
      if (token !== `Bearer ${works}`) return Response.json({ message: 'no' }, { status: 403 });
      gh.content = atob((JSON.parse(String(init.body)) as { content: string }).content);
      gh.writes++;
    }
    const file = { sha: String(gh.writes), content: btoa(gh.content) };
    return Response.json(init.method === 'PUT' ? { content: file } : file);
  }) as typeof fetch;
  return gh;
}

test('two browsers with a remote never use the same HOTP code', async () => {
  const { a } = await twoTabs();
  a.vault?.addText(BANK, Date.now(), a.device.id);
  await a.save(false);
  const gh = githubWith(a.file ?? '', 't');
  const store = memory();
  await store.set('vault', gh.content);
  const b = await tab(store);
  for (const app of [a, b]) {
    app.remotes.push(github('github'));
    await app.saveLocal();
  }
  const id = (JSON.parse(a.vault?.entries() ?? '[]') as { id: string }[])[0]?.id ?? '';
  let missed: string[] = [];
  const take = async (app: App) => {
    missed = [];
    const code = await app.useHotp(id, (names) => {
      missed = names;
    });
    return [code, ...missed];
  };
  expect(await take(a)).toEqual(['755224']);
  // The counter goes out by itself.
  while (a.syncing) await new Promise((done) => setTimeout(done, 10));
  expect(await take(b)).toEqual(['287082']);
  // Without an answer the code comes all the same, a moment later, and it says so.
  globalThis.fetch = (() => new Promise(() => {})) as unknown as typeof fetch;
  expect(await take(b)).toEqual(['359152', 'github']);
  a.lock();
  b.lock();
}, 10_000);

test('the counter of an HOTP code goes out at once', async () => {
  const { a } = await twoTabs();
  a.vault?.addText(BANK, Date.now(), a.device.id);
  await a.save(false);
  const gh = githubWith(a.file ?? '', 't');
  a.remotes.push(github('github'));
  await a.saveLocal();
  const id = (JSON.parse(a.vault?.entries() ?? '[]') as { id: string }[])[0]?.id ?? '';
  expect(await a.useHotp(id)).toBe('755224');
  // The page is often left (and locked) right after the copy.
  await new Promise((done) => setTimeout(done, 300));
  a.lock();
  expect(gh.writes).toBe(1);
});

test('a sync under way when the vault is locked still sends the change', async () => {
  const { a } = await twoTabs();
  await a.save(false);
  const gh = githubWith(a.file ?? '', 't');
  const answer = globalThis.fetch;
  globalThis.fetch = (async (...args: Parameters<typeof fetch>) => {
    await new Promise((done) => setTimeout(done, 30));
    return answer(...args);
  }) as typeof fetch;
  a.remotes.push(github('github'));
  await a.saveLocal();
  a.vault?.addText(GH, Date.now(), a.device.id);
  await a.save(false);
  const synced = a.syncAll();
  a.lock();
  expect(await synced).toEqual([{ name: 'github', result: 'pushed' }]);
  expect(gh.writes).toBe(1);
  expect([a.vault, a.remotes, a.syncing]).toEqual([null, [], false]);
  // The lock holds: nothing more is written, and the change is there after an unlock.
  const b = await tab(a.store);
  expect(b.vault?.entries()).toContain('GitHub');
  b.lock();
});

test('a remote that cannot be set up does not replace the one that works', async () => {
  const { store, a } = await twoTabs();
  const gh = githubWith(a.file ?? '', 'good');
  expect(await a.addRemote({ ...github('github'), token: 'good' })).toEqual([
    { name: 'github', result: 'up' },
  ]);
  a.vault?.addText(GH, Date.now(), a.device.id);
  await a.save(false);
  const now = async () => (await storedRemotes(store)).map((r) => ('token' in r ? r.token : ''));
  // Another repository under its name, then the same one with a token that only reads.
  await expect(a.addRemote({ ...github('github'), repo: 'me/other', token: 'good' })).rejects.toThrow(
    'remote-taken',
  );
  expect(a.remotes).toMatchObject([{ repo: 'me/v', token: 'good' }]);
  expect((await a.addRemote({ ...github('github'), token: 'reads' }))[0]?.error).toContain('403');
  expect(gh.writes).toBe(0);
  expect(await now()).toEqual(['good']);
  // A token that writes takes its place.
  githubWith(gh.content, 'new');
  expect((await a.addRemote({ ...github('github'), token: 'new' }))[0]?.result).toBe('pushed');
  expect(await now()).toEqual(['new']);
  a.lock();
});

test('a gist set up again keeps what its last write has to be checked against', async () => {
  const { store, a, b } = await twoTabs();
  offline();
  const gist = (token: string, id = 'g') =>
    ({ kind: 'gist', name: 'gist', id, file: 'vault.otpx', token, lastSync: 0 }) as const;
  a.remotes.push({ ...gist('t'), lastSync: 5, unverified: 'v1' });
  await a.saveLocal();
  // A device link received while the vault is closed, or in a tab that does not know the gist.
  b.pending = [gist('new')];
  if (b.vault) await b.opened(b.vault);
  expect(await storedRemotes(store)).toMatchObject([{ token: 'new', unverified: 'v1', lastSync: 5 }]);
  b.pending = [gist('t', 'another')];
  if (b.vault) await b.opened(b.vault);
  expect(await storedRemotes(store)).toMatchObject([{ id: 'g', unverified: 'v1' }]);
  // From the page of remotes; the token was not seen to work.
  await a.refresh();
  expect((await a.addRemote(gist('newer')))[0]?.error).toBe('GitHub unreachable');
  expect(await storedRemotes(store)).toMatchObject([{ id: 'g', token: 'new', unverified: 'v1' }]);
  a.lock();
  b.lock();
});

test('asking to write to an emptied file is not undone by what is stored', async () => {
  const { store, a, b } = await twoTabs();
  a.remotes.push({ ...github('one'), lastSync: 5 });
  await a.saveLocal();
  const [one] = a.remotes;
  if (one) one.lastSync = 0;
  await a.saveLocal();
  expect(a.remotes.map((r) => r.lastSync)).toEqual([0]);
  await b.saveLocal();
  expect((await tab(store)).remotes.map((r) => r.lastSync)).toEqual([0]);
});

/** A file picked in the browser; two handles of one `path` are the same file. */
function picked(name: string, path = name): FileSystemFileHandle {
  const h = { name, path, isSameEntry: async (o: unknown) => (o as { path: string }).path === path };
  return h as unknown as FileSystemFileHandle;
}

test('files added in two tabs are both still there after a reload', async () => {
  const { store, a, b } = await twoTabs();
  for (const [app, file] of [
    [a, 'one.otpx'],
    [b, 'two.otpx'],
  ] as const) {
    const name = await app.addHandle(picked(file));
    app.remotes.push({ kind: 'file', name, lastSync: 0 });
    await app.saveLocal();
  }
  const c = await tab(store);
  expect(c.remotes.map((r) => r.name).sort()).toEqual(['one.otpx', 'two.otpx']);
  expect([...c.files.keys()].sort()).toEqual(['one.otpx', 'two.otpx']);
  // The first tab can sync with the file of the second one without a reload.
  await a.refresh();
  expect(a.files.has('two.otpx')).toBe(true);
  await b.removeHandle('two.otpx');
  expect([...(await tab(store)).files.keys()]).toEqual(['one.otpx']);
});

test('two files of one name are two remotes, one file is one', async () => {
  const { store, a, b } = await twoTabs();
  expect(await a.addHandle(picked('vault.otpx', '/icloud'))).toBe('vault.otpx');
  expect(await b.addHandle(picked('vault.otpx', '/dropbox'))).toBe('vault.otpx (2)');
  expect(await b.addHandle(picked('vault.otpx', '/icloud'))).toBe('vault.otpx');
  expect((await tab(store)).files.size).toBe(2);
});

test('a setting changed keeps the others as they are now, in this tab and in others', async () => {
  const { store, a, b } = await twoTabs();
  const now = async () => JSON.parse((await tab(store)).vault?.settings() ?? '{}');
  await a.saveSettings({ auto_lock_secs: 60 });
  await a.saveSettings({ clipboard_clear_secs: 10 });
  expect(await now()).toMatchObject({ auto_lock_secs: 60, clipboard_clear_secs: 10 });
  await b.saveSettings({ clipboard_clear_secs: 60 });
  expect(await now()).toMatchObject({ auto_lock_secs: 60, clipboard_clear_secs: 60 });
  await Promise.all([a.saveSettings({ auto_lock_secs: 900 }), b.saveSettings({ clipboard_clear_secs: 20 })]);
  expect(await now()).toMatchObject({ auto_lock_secs: 900, clipboard_clear_secs: 20 });
});

test('preferences changed in two tabs are both kept, and two tabs are one device', async () => {
  const store = memory();
  const [a, b] = await Promise.all([tab(store), tab(store)]);
  expect(a.device.id).toBe(b.device.id);
  await a.savePrefs({ lang: 'de' });
  await b.savePrefs({ hideLock: true });
  expect((await tab(store)).prefs).toEqual({ lang: 'de', hideLock: true });
});
