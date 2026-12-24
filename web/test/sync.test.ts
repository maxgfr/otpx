import { afterEach, expect, test } from 'bun:test';
import {
  type Backend,
  fileHandle,
  fromDeviceSetup,
  gist,
  githubRepo,
  type SyncError,
  syncOne,
} from '../src/sync';
import { core } from './core';

/** A remote holding one file, with a version counter and optional forced conflicts. */
function fakeRemote(conflicts = 0): Backend & { content: string | null; puts: number } {
  let version = 0;
  let left = conflicts;
  const r = {
    content: null as string | null,
    puts: 0,
    async fetch() {
      return r.content === null ? null : { content: r.content, version: String(version) };
    },
    async push(content: string, base: string | null) {
      r.puts++;
      if (left > 0 && r.content !== null) {
        left--;
        version++;
        return 'conflict' as const;
      }
      if ((r.content === null ? null : String(version)) !== base) return 'conflict' as const;
      r.content = content;
      version++;
      return { version: String(version) };
    },
  };
  return r;
}

const GH = 'otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub';
const AWS = 'otpauth://totp/AWS:root?secret=GEZDGNBVGY3TQOJQ&issuer=AWS';

test('two devices edit offline and both changes survive, through conflicts', async () => {
  const remote = fakeRemote(1);
  const a = core.Vault.create('pw', 1, 'test');
  a.addText(GH, 2, 'a');
  expect(await syncOne(a, remote, 'a')).toBe('pushed');
  const b = core.Vault.unlockPassword(remote.content ?? '', 'pw');
  b.addText(AWS, 3, 'b');
  const ghId = (JSON.parse(a.entries()) as { id: string }[])[0]?.id ?? '';
  a.update(JSON.stringify({ id: ghId, note: 'from a' }), 4, 'a');
  expect(await syncOne(b, remote, 'b')).toBe('pushed');
  expect(await syncOne(a, remote, 'a')).toBe('merged');
  expect(await syncOne(b, remote, 'b')).toBe('pulled');
  for (const v of [a, b]) {
    const list = JSON.parse(v.entries()) as { label: string; note: string }[];
    expect(list.map((e) => e.label)).toEqual(['AWS (root)', 'GitHub (me)']);
    expect(list.find((e) => e.label === 'GitHub (me)')?.note).toBe('from a');
  }
  expect(await syncOne(a, remote, 'a')).toBe('up');
  expect(remote.puts).toBeGreaterThanOrEqual(4);
});

test('a remote holding another vault is refused', async () => {
  const remote = fakeRemote();
  const a = core.Vault.create('pw', 1, 'test');
  await syncOne(a, remote, 'a');
  const other = core.Vault.create('pw', 1, 'test');
  await expect(syncOne(other, remote, 'x')).rejects.toThrow('other-vault');
});

test('device links from the CLI map to web remotes', () => {
  const { remotes, skipped } = fromDeviceSetup({
    remotes: [
      { name: 'github', kind: 'github', repo: 'me/vault', path: 'vault.otpx', branch: '', last_sync: 0 },
      { name: 'gist', kind: 'gist', id: 'abc', file: 'vault.otpx' },
      { name: 'icloud', kind: 'folder', path: '/Users/me/iCloud' },
    ],
    tokens: [
      ['github', 'tok1'],
      ['gist', 'tok2'],
    ],
  });
  expect(remotes).toHaveLength(2);
  expect(remotes[0]).toMatchObject({ kind: 'github', repo: 'me/vault', token: 'tok1' });
  expect(remotes[1]).toMatchObject({ kind: 'gist', id: 'abc', token: 'tok2' });
  expect(skipped).toEqual(['icloud']);
});

test('a password change elsewhere is detected, then adopted with the new password', async () => {
  const remote = fakeRemote();
  const a = core.Vault.create('old pw', 1, 'a');
  a.addText(GH, 2, 'a');
  await syncOne(a, remote, 'a');
  const b = core.Vault.unlockPassword(remote.content ?? '', 'old pw');
  a.setPassword('new pw', 3, 'a');
  await syncOne(a, remote, 'a');
  b.addText(AWS, 4, 'b');
  // B's key is retired: the sync stops and hands over the remote file.
  let rekeyed = '';
  try {
    await syncOne(b, remote, 'b');
  } catch (e) {
    expect((e as SyncError).message).toBe('key-changed');
    rekeyed = (e as SyncError).remote ?? '';
  }
  expect(() => core.Vault.unlockPassword(rekeyed, 'old pw')).toThrow();
  const newer = core.Vault.unlockPassword(rekeyed, 'new pw');
  b.absorbRotated(newer, 5, 'b');
  expect(await syncOne(b, remote, 'b')).toBe('pushed');
  const labels = (
    JSON.parse(core.Vault.unlockPassword(remote.content ?? '', 'new pw').entries()) as { label: string }[]
  ).map((e) => e.label);
  expect(labels).toEqual(['AWS (root)', 'GitHub (me)']);
});

const MAIL = 'otpauth://totp/Mail:a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Mail';

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

/** GitHub's gists: writes without condition, revisions (`v<index>`), and what other devices
 *  write right before and right after the writes of this one. */
function fakeGist(first: string | null) {
  const g = {
    revisions: [first],
    beforePatch: [] as string[],
    afterPatch: [] as string[],
    /** Answers 500 to this many reads of an old revision. */
    broken: 0,
    /** Old revisions come cut, with a raw link that answers 404. */
    truncated: false,
    patches: 0,
    /** Leaves the last revision out of this many reads after a write. */
    lag: 0,
  };
  const answer = (at: number, cut = false) => {
    const content = g.revisions[at];
    return {
      history: g.revisions
        .slice(0, at + 1)
        .map((_, i) => ({ version: `v${i}` }))
        .reverse(),
      files: content
        ? {
            'vault.otpx': cut
              ? { content: content.slice(0, 9), truncated: true, raw_url: 'https://raw.test/x' }
              : { content },
          }
        : {},
    };
  };
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    const last = g.revisions.length - 1;
    if (url === 'https://raw.test/x') return new Response('404: Not Found', { status: 404 });
    if (init?.method === 'PATCH') {
      g.patches++;
      const body = JSON.parse(String(init.body)) as { files: Record<string, { content: string }> };
      g.revisions.push(...g.beforePatch.splice(0, 1), body.files['vault.otpx']?.content ?? null);
      g.revisions.push(...g.afterPatch.splice(0, 1));
      return Response.json(answer(g.revisions.length - 1));
    }
    if (url === 'https://api.test/gists/g') {
      const hidden = g.patches > 0 && g.lag > 0 ? 1 : 0;
      g.lag -= hidden;
      return Response.json(answer(last - hidden));
    }
    const at = /^https:\/\/api\.test\/gists\/g\/v(\d+)$/.exec(url)?.[1];
    if (at === undefined) return new Response('{}', { status: 404 });
    if (g.broken > 0) {
      g.broken--;
      return new Response('{}', { status: 500 });
    }
    return Response.json(answer(Number(at), g.truncated));
  }) as unknown as typeof fetch;
  return g;
}

function issuers(v: { entries(): string }): string[] {
  return (JSON.parse(v.entries()) as { issuer: string }[]).map((e) => e.issuer).sort();
}

/** This device's vault (GitHub), and copies of it as two others wrote it (AWS, Mail). */
function threeDevices() {
  const base = core.Vault.create('pw', 1, 'x');
  const shared = base.seal();
  const copy = (uri: string, at: number) => {
    const v = core.Vault.unlockPassword(shared, 'pw');
    v.addText(uri, at, 'other');
    return v.seal();
  };
  base.addText(GH, 2, 'here');
  return { here: base, shared, aws: copy(AWS, 3), mail: copy(MAIL, 4) };
}

const remoteGist = () => gist('t', 'g', 'vault.otpx', 'https://api.test');
const inGist = (g: { revisions: (string | null)[] }) =>
  issuers(core.Vault.unlockPassword(g.revisions.at(-1) ?? '', 'pw'));

/** Where a page keeps what a write still has to be checked against. */
function kept() {
  const u = {
    since: undefined as string | undefined,
    async save(since?: string) {
      u.since = since;
    },
  };
  return u;
}

test('a gist write that replaced another one loses nothing', async () => {
  const { here, aws, mail } = threeDevices();
  const g = fakeGist(aws);
  g.beforePatch.push(mail);
  expect(await syncOne(here, remoteGist(), 'here')).toBe('merged');
  expect(issuers(here)).toEqual(['AWS', 'GitHub', 'Mail']);
  expect(inGist(g)).toEqual(['AWS', 'GitHub', 'Mail']);
});

test('gist writes right before and right after this one are both merged', async () => {
  const { here, shared, aws, mail } = threeDevices();
  const g = fakeGist(shared);
  g.beforePatch.push(mail);
  g.afterPatch.push(aws);
  await syncOne(here, remoteGist(), 'here');
  expect(inGist(g)).toEqual(['AWS', 'GitHub', 'Mail']);
  // On a gist without a vault yet too.
  const again = threeDevices();
  const empty = fakeGist(null);
  empty.beforePatch.push(again.mail);
  await syncOne(again.here, remoteGist(), 'here');
  expect(inGist(empty)).toEqual(['GitHub', 'Mail']);
});

test('a vault taken away from a gist does not stop another one there', async () => {
  const g = fakeGist(core.Vault.create('pw', 1, 'x').seal());
  g.revisions.push(null);
  expect(await syncOne(threeDevices().here, remoteGist(), 'here')).toBe('pushed');
  expect(inGist(g)).toEqual(['GitHub']);
});

test('a gist slow to list a write is read again', async () => {
  const { here, shared, mail } = threeDevices();
  const g = fakeGist(shared);
  g.beforePatch.push(mail);
  g.lag = 2;
  await syncOne(here, remoteGist(), 'here');
  expect(inGist(g)).toEqual(['GitHub', 'Mail']);
  // It never shows it: not a success.
  here.addText(AWS, 5, 'here');
  g.lag = 100;
  await expect(syncOne(here, remoteGist(), 'here')).rejects.toThrow('does not show');
}, 20_000); // every read opens an encrypted vault

test('a gist revision that cannot be read is a failure, and the next sync reads it', async () => {
  for (const truncated of [false, true]) {
    const { here, aws, mail } = threeDevices();
    const g = fakeGist(aws);
    g.beforePatch.push(mail);
    g.truncated = truncated;
    g.broken = truncated ? 0 : 1;
    const u = kept();
    await expect(syncOne(here, remoteGist(), 'here', Date.now, u)).rejects.toThrow();
    expect(u.since).toBe('v0');
    g.truncated = false;
    // Another page, from what was stored.
    const reopened = core.Vault.unlockPassword(here.seal(), 'pw');
    await syncOne(reopened, remoteGist(), 'here', Date.now, u);
    expect(u.since).toBeUndefined();
    expect(inGist(g)).toEqual(['AWS', 'GitHub', 'Mail']);
    const { patches } = g;
    expect(await syncOne(reopened, remoteGist(), 'here', Date.now, u)).toBe('up');
    expect(g.patches).toBe(patches);
  }
});

test('what a gist write starts from is kept before the write', async () => {
  const { here, shared } = threeDevices();
  const g = fakeGist(shared);
  const at: [string | undefined, number][] = [];
  const u = { since: undefined, save: async (since?: string) => void at.push([since, g.patches]) };
  await syncOne(here, remoteGist(), 'here', Date.now, u);
  expect(at).toEqual([
    ['v0', 0],
    [undefined, 1],
  ]);
});

test('an error page is never taken for the vault', async () => {
  globalThis.fetch = (async (_: string, init?: RequestInit) =>
    String((init?.headers as Record<string, string>)?.Accept).includes('raw')
      ? new Response('unicorn', { status: 502 })
      : Response.json({ sha: 's', content: '' })) as unknown as typeof fetch;
  await expect(githubRepo('t', 'me/v', 'v', '', 'https://api.test').fetch()).rejects.toThrow('HTTP 502');
});

test('a file changed while it is written is merged, not replaced', async () => {
  const { here, shared, aws } = threeDevices();
  let content = shared;
  let during: string | null = aws;
  const handle = {
    name: 'vault.otpx',
    getFile: async () => new File([content], 'vault.otpx'),
    async createWritable() {
      let next = '';
      return {
        async write(c: string) {
          next += c;
          content = during ?? content;
          during = null;
        },
        async close() {
          content = next;
        },
        async abort() {},
      };
    },
  } as unknown as FileSystemFileHandle;
  expect(await syncOne(here, fileHandle(handle, true), 'here')).toBe('merged');
  expect(issuers(core.Vault.unlockPassword(content, 'pw'))).toEqual(['AWS', 'GitHub']);
});

test('used HOTP codes stay used after a deletion and an import', () => {
  const v = core.Vault.create('pw', 1, 'x');
  const uri = 'otpauth://hotp/Bank:a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0&issuer=Bank';
  const id = () => (JSON.parse(v.entries()) as { id: string }[])[0]?.id ?? '';
  v.addText(uri, 2, 'x');
  expect(v.useHotp(id())).toBe('755224');
  v.remove(id(), 4, 'x');
  v.addText(uri, 5, 'x');
  expect(v.useHotp(id())).toBe('287082');
  // The same account further on elsewhere: the counter follows.
  const r = JSON.parse(v.addText(uri.replace('counter=0', 'counter=3'), 7, 'x'));
  expect(r).toMatchObject({ added: 0, duplicates: 1, advanced: 1 });
  expect(v.useHotp(id())).toBe('969429');
});
