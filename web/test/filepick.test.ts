// File remotes against a mocked File System Access API: an existing file is opened (never
// truncated) and merged, and a file found empty after holding the vault is never written over.

import { expect, test } from 'bun:test';
import { createNewFile, ensureWriteAccess, filePickers, pickExistingFile } from '../src/filepick';
import { App } from '../src/state';
import type { Backing } from '../src/store';
import { backendOf, fileHandle, type SyncError, syncOne } from '../src/sync';
import { core } from './core';

type Permission = 'granted' | 'denied' | 'prompt';

/** A file handle over an in-memory file, with its permission prompts scripted. */
function fakeHandle(
  content: string,
  perm: { query?: Permission; request?: Permission | 'throws' } = {},
): FileSystemFileHandle & { content: string; writes: number; asked: number } {
  const f = {
    kind: 'file' as const,
    name: 'vault.otpx',
    content,
    writes: 0,
    asked: 0,
    async getFile() {
      return new File([f.content], f.name);
    },
    async createWritable() {
      let next = '';
      return {
        async write(c: string) {
          next += c;
        },
        async close() {
          f.content = next;
          f.writes++;
        },
      };
    },
    async queryPermission() {
      return perm.query ?? 'prompt';
    },
    async requestPermission() {
      f.asked++;
      if (perm.request === 'throws') throw new DOMException('User activation is required', 'SecurityError');
      return perm.request ?? 'granted';
    },
  };
  return f as unknown as FileSystemFileHandle & typeof f;
}

/** Pickers as Chromium behaves: the save picker truncates the existing file chosen in it. */
function fakePickers(file: ReturnType<typeof fakeHandle>) {
  const calls: { picker: string; options: unknown }[] = [];
  return {
    calls,
    async showOpenFilePicker(options: unknown) {
      calls.push({ picker: 'open', options });
      return [file];
    },
    async showSaveFilePicker(options: unknown) {
      calls.push({ picker: 'save', options });
      file.content = '';
      return file;
    },
  };
}

const GH = 'otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub';
const AWS = 'otpauth://totp/AWS:root?secret=GEZDGNBVGY3TQOJQ&issuer=AWS';
const BANK = 'otpauth://hotp/Bank:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0&issuer=Bank';

function labels(v: { entries(): string }): string[] {
  return (JSON.parse(v.entries()) as { label: string }[]).map((e) => e.label).sort();
}

/** This browser's vault, and a copy of it with an entry this browser does not have yet. */
function twoCopies() {
  const here = core.Vault.create('pw', 1, 'here');
  here.addText(GH, 2, 'here');
  const there = core.Vault.unlockPassword(here.seal(), 'pw');
  there.addText(AWS, 3, 'there');
  here.addText(BANK, 4, 'here');
  return { here, elsewhere: there.seal() };
}

test('the actions offered follow the pickers the browser has', () => {
  expect(filePickers({})).toEqual({ open: false, create: false });
  const file = fakeHandle('');
  expect(filePickers(fakePickers(file))).toEqual({ open: true, create: true });
  expect(filePickers({ showSaveFilePicker: fakePickers(file).showSaveFilePicker })).toEqual({
    open: false,
    create: true,
  });
});

test('an existing file is opened, not saved over, then asked for write access', async () => {
  const file = fakeHandle('kept');
  const pickers = fakePickers(file);
  const handle = await pickExistingFile(pickers);
  expect(handle).toBe(file);
  expect(pickers.calls.map((c) => c.picker)).toEqual(['open']);
  expect(pickers.calls[0]?.options).toMatchObject({ multiple: false });
  expect(file.content).toBe('kept');
  expect(file.asked).toBe(1);
});

test('no prompt when write access is already granted', async () => {
  const file = fakeHandle('kept', { query: 'granted' });
  await pickExistingFile(fakePickers(file));
  expect(file.asked).toBe(0);
});

test('a refused write access stops the pick', async () => {
  const file = fakeHandle('kept', { request: 'denied' });
  await expect(pickExistingFile(fakePickers(file))).rejects.toThrow('file access not granted');
  await expect(ensureWriteAccess(file)).rejects.toThrow('file access not granted');
});

test('a prompt that cannot show now is left to the next sync', async () => {
  const file = fakeHandle('kept', { request: 'throws' });
  expect(await pickExistingFile(fakePickers(file))).toBe(file);
  expect(file.content).toBe('kept');
});

test('a cancelled pick changes nothing', async () => {
  const cancelled = {
    async showOpenFilePicker(): Promise<FileSystemFileHandle[]> {
      throw new DOMException('The user aborted a request.', 'AbortError');
    },
  };
  await expect(pickExistingFile(cancelled)).rejects.toThrow(/abort/i);
  await expect(pickExistingFile({})).rejects.toThrow();
});

test('a new file goes through the save picker with a suggested name', async () => {
  const file = fakeHandle('');
  const pickers = fakePickers(file);
  expect(await createNewFile(pickers)).toBe(file);
  expect(pickers.calls).toEqual([
    { picker: 'save', options: expect.objectContaining({ suggestedName: 'vault.otpx' }) },
  ]);
});

test('an existing file picked to sync with is merged, and what it held survives', async () => {
  const { here, elsewhere } = twoCopies();
  const file = fakeHandle(elsewhere);
  const handle = await pickExistingFile(fakePickers(file));
  expect(await syncOne(here, fileHandle(handle), 'here')).toBe('merged');
  expect(labels(here)).toEqual(['AWS (root)', 'Bank (alice)', 'GitHub (me)']);
  expect(labels(core.Vault.unlockPassword(file.content, 'pw'))).toEqual([
    'AWS (root)',
    'Bank (alice)',
    'GitHub (me)',
  ]);
});

test('a file emptied after holding the vault is refused, never written', async () => {
  const { here } = twoCopies();
  const file = fakeHandle('  \n');
  await expect(syncOne(here, fileHandle(file, true), 'here')).rejects.toThrow('file-emptied');
  expect(file.writes).toBe(0);
  // A file remote never synced is a new one: an empty file takes this vault.
  expect(await syncOne(here, fileHandle(file), 'here')).toBe('pushed');
  expect(file.writes).toBe(1);
});

test('a remote whose last sync succeeded expects its file to hold the vault', async () => {
  const file = fakeHandle('');
  const files = new Map([['vault.otpx', file as FileSystemFileHandle]]);
  const fresh = backendOf({ kind: 'file', name: 'vault.otpx', lastSync: 0 }, files);
  const synced = backendOf({ kind: 'file', name: 'vault.otpx', lastSync: 1 }, files);
  expect(await fresh?.fetch()).toBeNull();
  const err = await synced?.fetch().catch((e: SyncError) => e);
  expect((err as SyncError).message).toBe('file-emptied');
});

function memoryStore(): Backing {
  const m = new Map<string, unknown>();
  return {
    async get<T>(k: string) {
      return m.get(k) as T | undefined;
    },
    async set(k: string, v: unknown) {
      m.set(k, v);
    },
    async setAll(entries: [string, unknown][]) {
      for (const [k, v] of entries) m.set(k, v);
    },
    async del(k: string) {
      m.delete(k);
    },
    async clear() {
      m.clear();
    },
  };
}

test('the app keeps an emptied file untouched until told to write to it', async () => {
  const { here } = twoCopies();
  const app = new App();
  app.store = memoryStore();
  app.device = { id: 'here', name: 'here' };
  app.vault = here;
  const file = fakeHandle('', { query: 'granted' });
  app.files.set('vault.otpx', file);
  app.remotes = [{ kind: 'file', name: 'vault.otpx', lastSync: 1 }];

  expect(await app.syncAll()).toEqual([{ name: 'vault.otpx', error: 'file-emptied' }]);
  expect(file.writes).toBe(0);
  expect(app.emptied.has('vault.otpx')).toBe(true);
  // Syncing again changes nothing while the user has not decided.
  await app.syncAll();
  expect(file.writes).toBe(0);

  expect(await app.overwriteEmptied('vault.otpx')).toEqual([{ name: 'vault.otpx', result: 'pushed' }]);
  expect(file.writes).toBe(1);
  expect(app.emptied.size).toBe(0);
  expect(app.remotes[0]?.lastSync).toBeGreaterThan(0);
  expect(labels(core.Vault.unlockPassword(file.content, 'pw'))).toEqual(['Bank (alice)', 'GitHub (me)']);
});
