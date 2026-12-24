// End to end in a real browser: create, add, codes, copy, edit, share, lock, unlock, receive.
// SHOTS=dir also writes a screenshot of every screen (design review).

import { expect, type Page, test } from '@playwright/test';

const PW = 'correct horse battery staple';
const GH = 'otpauth://totp/GitHub:me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub';
const AWS = 'otpauth://totp/AWS:root?secret=GEZDGNBVGY3TQOJQ&issuer=AWS&digits=8&algorithm=SHA256';
const BANK = 'otpauth://hotp/Bank:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0&issuer=Bank';

async function shot(page: Page, name: string): Promise<void> {
  const dir = process.env.SHOTS;
  if (!dir) return;
  await page.waitForTimeout(150);
  const scheme = process.env.DARK ? '-dark' : '';
  await page.screenshot({ path: `${dir}/${test.info().project.name}${scheme}-${name}.png`, fullPage: true });
}

async function createVault(page: Page): Promise<void> {
  await page.goto('/');
  await shot(page, '01-welcome');
  await page.getByRole('link', { name: /Create a vault/ }).click();
  await page.getByLabel('Master password').fill(PW);
  await page.getByLabel('Repeat it').fill(PW);
  await shot(page, '02-create');
  await page.getByRole('button', { name: 'Create the vault' }).click();
  await expect(page.getByRole('heading', { name: 'Your recovery code' })).toBeVisible();
  await shot(page, '03-recovery');
  await page.getByText('I wrote it down').click();
  await page.getByRole('button', { name: 'Continue' }).click();
}

test.use({ locale: 'en-US' });

test('create, add, read codes, edit, share, lock and unlock', async ({ page, context, browserName }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  if (browserName === 'chromium') await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await createVault(page);
  await expect(page.getByRole('heading', { name: 'No account yet' })).toBeVisible();
  await shot(page, '04-empty');

  await page.goto('/#/add');
  await page.getByRole('tab', { name: 'Paste' }).click();
  await page.getByLabel('Links').fill([GH, AWS, BANK].join('\n'));
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  await expect(page.getByText('Added 3 accounts.')).toBeVisible();
  await shot(page, '05-added');

  await page.goto('/#/');
  const board = page.getByRole('list', { name: 'Accounts' });
  await expect(board.getByRole('listitem')).toHaveCount(3);
  // Codes come from the Rust core: 6 digits grouped for GitHub, 8 for AWS.
  await expect(board.getByRole('listitem').filter({ hasText: 'AWS' }).locator('.code')).toHaveText(
    /^\d{4} \d{4}$/,
  );
  await expect(board.getByRole('listitem').filter({ hasText: 'GitHub' }).locator('.code')).toHaveText(
    /^\d{3} \d{3}$/,
  );
  await expect(board.getByRole('listitem').filter({ hasText: 'Bank' }).locator('.code')).toHaveText(
    '••• •••',
  );
  await shot(page, '06-list');

  await page.getByRole('button', { name: 'Copy the code of GitHub (me@example.com)' }).click();
  await expect(page.locator('.tag.is-copied')).toHaveCount(1);
  if (browserName === 'chromium') {
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    expect(clip).toMatch(/^\d{6}$/);
  }
  await shot(page, '07-copied');

  // Search keeps one tag; Enter copies it.
  await page.getByLabel('Search accounts').fill('aws');
  await expect(board.getByRole('listitem')).toHaveCount(1);
  await page.getByLabel('Search accounts').fill('');

  await page.getByRole('link', { name: 'Open GitHub (me@example.com)' }).click();
  await expect(page.getByRole('heading', { name: 'GitHub (me@example.com)' })).toBeVisible();
  await page.getByRole('button', { name: 'QR code' }).click();
  await expect(page.getByRole('img', { name: 'QR code' })).toBeVisible();
  await shot(page, '08-account');

  await page.getByRole('link', { name: 'Edit' }).click();
  await page.getByLabel('Note').fill('work org');
  await page.getByLabel('Tags').fill('work, dev');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByText('work org')).toBeVisible();

  await page.getByRole('link', { name: 'Share' }).click();
  await page.getByRole('button', { name: 'Make the link' }).click();
  const link = await page.locator('input.link-out').inputValue();
  expect(link).toMatch(/#s=3\./);
  await shot(page, '09-share');

  for (const [route, name] of [
    ['#/sync', '10-sync'],
    ['#/transfer', '11-transfer'],
    ['#/settings', '12-settings'],
    ['#/add', '13-add'],
  ] as const) {
    await page.goto(`/${route}`);
    await page.waitForSelector('h1');
    await shot(page, name);
  }

  // A PIN for this browser: set it, lock, a wrong PIN is counted, the right one opens.
  await page.goto('/#/settings');
  await page.getByLabel('New PIN (4 to 12 digits)').fill('482913');
  await page.getByRole('button', { name: 'Set a PIN' }).click();
  await expect(page.getByRole('button', { name: 'Remove the PIN' })).toBeVisible();
  await page.getByRole('button', { name: 'Lock' }).first().click();
  await expect(page.getByLabel('PIN')).toBeVisible();
  await page.getByLabel('PIN').fill('000000');
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByText('Wrong PIN. 4 attempts left.')).toBeVisible();
  await page.getByLabel('PIN').fill('482913');
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByRole('list', { name: 'Accounts' })).toBeVisible();

  await page.getByRole('button', { name: 'Lock' }).first().click();
  await page.getByRole('button', { name: 'Use the master password' }).click();
  await expect(page.getByRole('heading', { name: 'Unlock' })).toBeVisible();
  await page.getByLabel('Master password').fill('wrong');
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByText(/Wrong password/)).toBeVisible();
  await shot(page, '14-unlock-error');
  await page.getByLabel('Master password').fill(PW);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByRole('list', { name: 'Accounts' }).getByRole('listitem')).toHaveCount(3);

  // HOTP: tapping reveals and copies the counter's code, the counter moves on.
  await page.getByRole('button', { name: 'Copy the code of Bank (alice)' }).click();
  await expect(page.locator('#toast')).toContainText(/Copied|Copy/);
  console.log('toast:', await page.locator('#toast').textContent());
  if (browserName === 'chromium')
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('755224');

  // A second browser opens the share link into its own vault.
  const other = await context.browser()?.newContext({ locale: 'en-US' });
  if (other) {
    const p2 = await other.newPage();
    await createVault(p2);
    await p2.goto(`/${link.slice(link.indexOf('#'))}`);
    await expect(p2.getByRole('heading', { name: 'Shared with you' })).toBeVisible();
    await shot(p2, '15-receive');
    await p2.getByRole('button', { name: 'Add to my vault' }).click();
    await expect(p2.getByText('Added 1 account.')).toBeVisible();
    await other.close();
  }
  // The offline cache registers under Trusted Types.
  await expect
    .poll(() => page.evaluate(async () => !!(await navigator.serviceWorker.getRegistration())))
    .toBe(true);
  expect(errors).toEqual([]);
});

test('a long issuer ends with an ellipsis in the list, as its account does', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await createVault(page);
  await page.goto('/#/add');
  await page.getByRole('tab', { name: 'Paste' }).click();
  await page
    .getByLabel('Links')
    .fill('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=Paper%20Lane%20Books%20and%20Stationery');
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  await expect(page.getByText('Added 1 account.')).toBeVisible();
  await page.goto('/#/');
  // The text itself is what gets cut: a flex row would cut it with no ellipsis.
  const name = page.getByRole('list', { name: 'Accounts' }).getByText(/^Paper Lane Books/);
  const cut = await name.evaluate((el) => {
    const s = getComputedStyle(el);
    return { display: s.display, ellipsis: s.textOverflow, cut: el.scrollWidth > el.clientWidth };
  });
  expect(cut).toEqual({ display: 'block', ellipsis: 'ellipsis', cut: true });
});

test('English whatever the browser language, German from the settings, kept after a refresh', async ({
  browser,
}) => {
  const ctx = await browser.newContext({ locale: 'de-DE' });
  const page = await ctx.newPage();
  await page.goto('/');
  await expect(page.getByRole('link', { name: /Create a vault/ })).toBeVisible();
  await page.getByRole('link', { name: /Create a vault/ }).click();
  await page.getByLabel('Master password').fill('1234');
  await expect(page.getByText(/Digits only/)).toBeVisible();
  await page.getByLabel('Master password').fill(PW);
  await page.getByLabel('Repeat it').fill(PW);
  await page.getByRole('button', { name: 'Create the vault' }).click();
  await page.getByText('I wrote it down').click();
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.goto('/#/settings');
  await page.getByLabel('Language').selectOption('de');
  await expect(page.getByRole('heading', { name: 'Einstellungen' })).toBeVisible();
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Entsperren' })).toBeVisible();
  await expect(page.locator('html')).toHaveAttribute('lang', 'de');
  await ctx.close();
});

test('a file remote opens an existing file as is, and leaves it alone once emptied', async ({ page }) => {
  // The pickers hand out a file of the origin private file system: a real file handle. The
  // save picker truncates in Chromium, so picking an existing file must not go through it.
  await page.addInitScript(() => {
    const file = async () =>
      (await navigator.storage.getDirectory()).getFileHandle('vault.otpx', { create: true });
    Object.assign(window, {
      showOpenFilePicker: async () => [await file()],
      showSaveFilePicker: async () => {
        throw new Error('the save picker was used');
      },
    });
  });
  const read = () =>
    page.evaluate(async () => {
      const dir = await navigator.storage.getDirectory();
      return (await (await dir.getFileHandle('vault.otpx', { create: true })).getFile()).text();
    });
  const toast = page.locator('#toast');
  await createVault(page);
  await page.goto('/#/sync');
  await page.getByText('A file on this computer').click();
  await page.getByRole('button', { name: 'Use an existing file' }).click();
  await expect(toast).toContainText('vault.otpx: Synced: sent.');
  expect(await read()).not.toBe('');

  // Emptied behind otpx's back: the sync refuses to write and asks.
  await page.evaluate(async () => {
    const dir = await navigator.storage.getDirectory();
    const w = await (await dir.getFileHandle('vault.otpx')).createWritable();
    await w.close();
  });
  await page.goto('/#/');
  await page.goto('/#/sync');
  await page.getByRole('button', { name: 'Sync now', exact: true }).click();
  await expect(page.getByRole('alert').filter({ hasText: 'The file is empty' })).toBeVisible();
  await shot(page, '16-file-emptied');
  expect(await read()).toBe('');
  await page.getByRole('button', { name: "Write this browser's vault to it" }).click();
  await expect(toast).toContainText('vault.otpx: Synced: sent.');
  await expect(page.getByRole('alert').filter({ hasText: 'The file is empty' })).toHaveCount(0);
  expect(await read()).not.toBe('');
});

test('two tabs keep the changes of both, and forgetting the vault leaves other apps alone', async ({
  page,
  context,
}) => {
  await createVault(page);
  // Another app of the same origin (the old address, maxgfr.github.io, was shared).
  await page.evaluate(async () => {
    localStorage.setItem('other-app', 'kept');
    const cache = await caches.open('other-app-v1');
    await cache.put('/other', new Response('kept'));
    await new Promise<void>((done, fail) => {
      const open = indexedDB.open('other-app', 1);
      open.onupgradeneeded = () => open.result.createObjectStore('kv').put('kept', 'k');
      open.onsuccess = () => {
        open.result.close();
        done();
      };
      open.onerror = () => fail(open.error);
    });
  });

  const second = await context.newPage();
  await second.goto('/');
  await second.getByLabel('Master password').fill(PW);
  await second.getByRole('button', { name: 'Unlock' }).click();
  await expect(second.getByRole('heading', { name: 'No account yet' })).toBeVisible();
  const add = async (tab: Page, uri: string) => {
    await tab.goto('/#/add');
    await tab.getByRole('tab', { name: 'Paste' }).click();
    await tab.getByLabel('Links').fill(uri);
    await tab.getByRole('button', { name: 'Add', exact: true }).click();
    await expect(tab.getByText('Added 1 account.')).toBeVisible();
  };
  await add(page, GH);
  await add(second, AWS);
  await second.goto('/#/');
  await expect(second.getByRole('list', { name: 'Accounts' }).getByRole('listitem')).toHaveCount(2);

  await second.goto('/#/settings');
  await second.locator('details.danger-zone summary').click();
  await second.locator('details.danger-zone button').click();
  await expect(second.getByRole('link', { name: /Create a vault/ })).toBeVisible();
  const left = await second.evaluate(async () => {
    const db = await new Promise<IDBDatabase>((done, fail) => {
      const open = indexedDB.open('other-app', 1);
      open.onsuccess = () => done(open.result);
      open.onerror = () => fail(open.error);
    });
    const row = await new Promise((done) => {
      const get = db.transaction('kv').objectStore('kv').get('k');
      get.onsuccess = () => done(get.result);
    });
    const hit = await (await caches.open('other-app-v1')).match('/other');
    return [localStorage.getItem('other-app'), row, await hit?.text()];
  });
  expect(left).toEqual(['kept', 'kept', 'kept']);
});

// One Google transfer in three QR codes, an account in each (made-up secrets).
const TRANSFER = [
  'otpauth-migration://offline?data=ChwKCgEBAQEBAQEBAQESAm1lGgRTdmMxIAEoATACEAEYAyAAKJIh',
  'otpauth-migration://offline?data=ChwKCgICAgICAgICAgISAm1lGgRTdmMyIAEoATACEAEYAyABKJIh',
  'otpauth-migration://offline?data=ChwKCgMDAwMDAwMDAwMSAm1lGgRTdmMzIAEoATACEAEYAyACKJIh',
];

test('a Google transfer read in parts says which codes are missing', async ({ page }) => {
  await createVault(page);
  await page.goto('/#/add');
  await page.getByRole('tab', { name: 'Paste' }).click();
  const add = async (code: number) => {
    await page.getByLabel('Links').fill(TRANSFER[code - 1] ?? '');
    await page.getByRole('button', { name: 'Add', exact: true }).click();
  };
  await add(2);
  await expect(page.getByText('code 1, 3 of 3 not read yet')).toBeVisible();
  // The codes read before count.
  await add(1);
  await expect(page.getByText('code 3 of 3 not read yet')).toBeVisible();
  await add(3);
  await expect(page.getByText('Added 1 account.', { exact: true })).toBeVisible();
  await expect(page.getByText('not read yet')).toHaveCount(0);

  // One file per code: said once, after the last file.
  await page.goto('/#/transfer');
  const file = (code: number) => ({
    name: `code${code}.txt`,
    mimeType: 'text/plain',
    buffer: Buffer.from(TRANSFER[code - 1] ?? ''),
  });
  await page.locator('input[type=file]').setInputFiles([file(1), file(3)]);
  await expect(page.getByText('code 2 of 3 not read yet')).toHaveCount(1);
});

test('an export names the tags and notes it drops before the download', async ({ page }) => {
  await createVault(page);
  await page.goto('/#/add');
  await page.getByRole('tab', { name: 'Paste' }).click();
  await page.getByLabel('Links').fill([GH, AWS].join('\n'));
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  await page.goto('/#/');
  await page.getByRole('link', { name: 'Open GitHub (me@example.com)' }).click();
  await page.getByRole('link', { name: 'Edit' }).click();
  await page.getByLabel('Note').fill('work org');
  await page.getByLabel('Tags').fill('work, dev');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByText('work org')).toBeVisible();

  await page.goto('/#/transfer');
  let downloads = 0;
  page.on('download', () => {
    downloads += 1;
  });
  await page.getByLabel('Format').selectOption('2fas');
  await page.getByRole('button', { name: 'Download', exact: true }).click();
  await expect(page.getByText('no place for tags')).toContainText('GitHub (me@example.com) [work, dev]');
  await expect(page.getByText('no place for notes')).toContainText('GitHub (me@example.com)');
  expect(downloads).toBe(0);
  const saved = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download anyway' }).click();
  expect((await saved).suggestedFilename()).toBe('otpx-2fas.2fas');
  // Aegis keeps both: nothing to confirm.
  await page.getByLabel('Format').selectOption('aegis');
  await expect(page.getByText('no place for')).toHaveCount(0);
  const kept = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download', exact: true }).click();
  await kept;
});

test('each setting keeps what the others were changed to', async ({ page }) => {
  await createVault(page);
  await page.goto('/#/settings');
  const toast = page.locator('#toast');
  const lock = page.getByLabel('Lock after');
  const clipboard = page.getByLabel('Clear the clipboard after');
  await expect(lock).toHaveValue('300');
  await lock.selectOption('60');
  await expect(toast).toContainText('Saved');
  await clipboard.selectOption('10');
  await page.waitForTimeout(300);
  await page.goto('/#/');
  await page.goto('/#/settings');
  await expect(clipboard).toHaveValue('10');
  await expect(lock).toHaveValue('60');
});

test('files added in two tabs both sync after a reload', async ({ page, context }) => {
  await context.addInitScript(() => {
    Object.assign(window, {
      showOpenFilePicker: async () => [
        await (await navigator.storage.getDirectory()).getFileHandle(`${window.name}.otpx`, { create: true }),
      ],
    });
  });
  await createVault(page);
  const second = await context.newPage();
  await second.goto('/');
  const unlock = async (tab: Page) => {
    await tab.getByLabel('Master password').fill(PW);
    await tab.getByRole('button', { name: 'Unlock' }).click();
    await expect(tab.getByRole('heading', { name: 'No account yet' })).toBeVisible();
  };
  await unlock(second);
  // Both tabs are open before either adds its file.
  for (const [tab, name] of [
    [page, 'one'],
    [second, 'two'],
  ] as const) {
    await tab.evaluate((n) => {
      window.name = n;
    }, name);
    await tab.goto('/#/sync');
    await tab.getByText('A file on this computer').click();
    await tab.getByRole('button', { name: 'Use an existing file' }).click();
    await expect(tab.locator('#toast')).toContainText(`${name}.otpx: Synced`);
  }
  await second.close();
  await page.goto('/#/');
  await page.reload();
  await unlock(page);
  const read = (name: string) =>
    page.evaluate(async (n) => {
      const dir = await navigator.storage.getDirectory();
      return (await (await dir.getFileHandle(n)).getFile()).text();
    }, `${name}.otpx`);
  const before = [await read('one'), await read('two')];
  await page.goto('/#/add');
  await page.getByRole('tab', { name: 'Paste' }).click();
  await page.getByLabel('Links').fill(GH);
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  await expect.poll(async () => (await read('one')) !== before[0]).toBe(true);
  await expect.poll(async () => (await read('two')) !== before[1]).toBe(true);
});

test('a Google export that would hold no account is refused and says why', async ({ page }) => {
  await createVault(page);
  let downloads = 0;
  page.on('download', () => {
    downloads += 1;
  });
  await page.goto('/#/transfer');
  await page.getByLabel('Format').selectOption('uris');
  await page.getByRole('button', { name: 'Download', exact: true }).click();
  await expect(page.getByText('There is no account to export yet.')).toBeVisible();

  await page.goto('/#/add');
  await page.getByRole('tab', { name: 'Paste' }).click();
  await page.getByLabel('Links').fill('otpauth://steam/Steam:gamer?secret=JBSWY3DPEHPK3PXP');
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  await expect(page.getByText('Added 1 account.')).toBeVisible();
  await page.goto('/#/transfer');
  await page.getByLabel('Format').selectOption('google');
  await page.getByRole('button', { name: 'Download', exact: true }).click();
  const none = page.getByText('nothing was written: Steam (gamer)');
  await expect(none).toHaveCount(1);
  await page.getByRole('button', { name: 'Show the codes' }).click();
  await expect(none).toHaveCount(2);
  expect(downloads).toBe(0);
});

test('the board follows what a sync changed', async ({ page, context }) => {
  await context.addInitScript(() => {
    Object.assign(window, {
      showOpenFilePicker: async () => [
        await (await navigator.storage.getDirectory()).getFileHandle('vault.otpx', { create: true }),
      ],
    });
  });
  await createVault(page);
  await page.goto('/#/add');
  await page.getByRole('tab', { name: 'Paste' }).click();
  await page.getByLabel('Links').fill([GH, AWS].join('\n'));
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  await expect(page.getByText('Added 2 accounts.')).toBeVisible();
  await page.goto('/#/sync');
  await page.getByText('A file on this computer').click();
  await page.getByRole('button', { name: 'Use an existing file' }).click();
  await expect(page.locator('#toast')).toContainText('vault.otpx: Synced');
  await page.goto('/#/');
  const rows = page.getByRole('list', { name: 'Accounts' }).getByRole('listitem');
  await expect(rows).toHaveCount(2);

  // Deleted elsewhere while this list is on screen.
  const second = await context.newPage();
  await second.goto('/');
  await second.getByLabel('Master password').fill(PW);
  await second.getByRole('button', { name: 'Unlock' }).click();
  await second.getByRole('link', { name: 'Open GitHub (me@example.com)' }).click();
  await second.locator('details.danger-zone summary').click();
  await second.locator('details.danger-zone button').click();
  await expect(second.locator('#toast')).toContainText('Deleted GitHub (me@example.com).');

  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText('AWS');
});

test('two encrypted files are each asked for their password', async ({ page }) => {
  await createVault(page);
  await page.goto('/#/add');
  await page.getByRole('tab', { name: 'Paste' }).click();
  await page.getByLabel('Links').fill(GH);
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  await page.goto('/#/transfer');
  await page.getByLabel('Password (Aegis').fill('backup password');
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download', exact: true }).click();
  const chunks: Buffer[] = [];
  for await (const c of await (await download).createReadStream()) chunks.push(c as Buffer);
  const file = (name: string) => ({ name, mimeType: 'application/json', buffer: Buffer.concat(chunks) });
  await page.locator('input[type=file]').setInputFiles([file('one.json'), file('two.json')]);
  const ask = page.locator('.form-status form');
  await expect(ask).toHaveCount(2);
  for (const left of [1, 0]) {
    await ask.first().locator('input').fill('backup password');
    await ask.first().getByRole('button').click();
    await expect(ask).toHaveCount(left);
    await expect(page.getByText('one.json')).toBeVisible();
    await expect(page.getByText('two.json')).toBeVisible();
  }
});
