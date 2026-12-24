// Import from other apps, export to them, move to a phone.

import { h, icon, mount, rich, svgUrl } from '../dom';
import { t } from '../i18n';
import { app } from '../state';
import { button, bytesOf, download, field, input, notice, pageHead, select } from '../ui';
import { accounts, type Batch, core, type ImportResult, type MissingCodes, message } from '../wasm';
import { report, stillMissing } from './add';

export function transfer(main: HTMLElement): void {
  const v = app.vault;
  if (!v) return;
  const importStatus = h('div', { class: 'form-status', 'aria-live': 'polite' });
  const picker = h('input', { type: 'file', multiple: true, class: 'file-input' });
  const seen: Batch[] = [];
  /** Imports `files` and says in `status` what became of them. */
  const importFiles = async (files: File[], status = importStatus, password?: string) => {
    const results: HTMLElement[] = [];
    // Known once every file is read: a transfer is often one screenshot per code.
    let missing: MissingCodes[] = [];
    let changed = false;
    for (const f of files) {
      try {
        const r = JSON.parse(
          v.importBytes(await bytesOf(f), 'auto', password, Date.now(), app.device.id),
        ) as ImportResult;
        changed ||= r.added > 0 || r.advanced > 0;
        if (r.batches.length) missing = stillMissing(seen, r);
        results.push(h('p', { class: 'file-name' }, f.name), report({ ...r, missing: [] }));
      } catch (e) {
        const m = message(e);
        if (m.startsWith('needs-password:')) {
          const fmt = m.slice('needs-password:'.length);
          const pw = input({ type: 'password', autocomplete: 'off', required: true });
          // Its own place: the other files keep what is said of them, and their password form.
          const mine = h('div');
          const form = h(
            'form',
            {
              class: 'form',
              onsubmit: ((ev: Event) => {
                ev.preventDefault();
                void importFiles([f], mine, pw.value);
              }) as EventListener,
            },
            field(t('transfer.import.password', { format: fmt }), pw),
            h(
              'div',
              { class: 'actions' },
              button(t('transfer.import.submit'), () => {}, { kind: 'primary', type: 'submit' }),
            ),
          );
          mount(mine, h('p', { class: 'file-name' }, f.name), form);
          results.push(mine);
          setTimeout(() => pw.focus(), 0);
        } else {
          results.push(h('p', { class: 'file-name' }, f.name), notice(m, 'error'));
        }
      }
    }
    if (changed) await app.save();
    for (const m of missing)
      results.push(notice(t('add.missing', { list: m.codes.join(', '), n: m.of }), 'warn'));
    mount(status, ...results);
  };
  picker.addEventListener('change', () => void importFiles([...(picker.files ?? [])]));

  const formats = JSON.parse(core.exportFormats()) as [string, string][];
  const fmt = select(
    formats.map(([n, d]) => [n, d] as [string, string]),
    'aegis',
  );
  const pw = input({ type: 'password', autocomplete: 'new-password' });
  const exportStatus = h('div', { class: 'form-status', 'aria-live': 'polite' });
  /** The Google transfer codes, and what cannot go there. */
  const google = () => JSON.parse(v.googleTransfer('')) as { codes: string[]; left_out: string[] };
  /** Why `format` would hold no account at all, if so: such a file is not made. */
  const nothing = (format: string): HTMLElement | null => {
    if (!accounts(v).length) return notice(t('transfer.empty'), 'error');
    if (format !== 'google') return null;
    const g = google();
    if (g.codes.length) return null;
    return notice(t('transfer.google.none', { list: g.left_out.join(', ') }), 'error');
  };
  /** The accounts Google Authenticator cannot take, as a notice. */
  const leftOut = (list: string[]): HTMLElement[] =>
    list.length ? [notice(t('transfer.phone.leftout', { list: list.join(', ') }), 'warn')] : [];
  /** What `format` has no place for, as notices. */
  const drops = (format: string): HTMLElement[] => {
    const d = JSON.parse(v.dropped(format, '')) as { tags: string[]; notes: string[] };
    return [
      d.tags.length ? notice(t('transfer.drops.tags', { list: d.tags.join(', ') }), 'warn') : null,
      d.notes.length ? notice(t('transfer.drops.notes', { list: d.notes.join(', ') }), 'warn') : null,
    ].filter((n) => n !== null);
  };
  const write = () => {
    try {
      const name = fmt.value;
      const body = v.export(name, '', name === 'aegis' && pw.value ? pw.value : undefined, Date.now());
      const ext: Record<string, string> = {
        uris: 'txt',
        google: 'txt',
        aegis: 'json',
        '2fas': '2fas',
        andotp: 'json',
        bitwarden: 'json',
        csv: 'csv',
        paper: 'html',
      };
      download(`otpx-${name}.${ext[name] ?? 'txt'}`, body, name === 'paper' ? 'text/html' : 'text/plain');
      mount(exportStatus);
    } catch (err) {
      mount(exportStatus, notice(message(err), 'error'));
    }
  };
  fmt.addEventListener('change', () => mount(exportStatus));
  const exportForm = h(
    'form',
    {
      class: 'form',
      onsubmit: ((e: Event) => {
        e.preventDefault();
        const none = nothing(fmt.value);
        if (none) {
          mount(exportStatus, none);
          return;
        }
        const lost = [...(fmt.value === 'google' ? leftOut(google().left_out) : []), ...drops(fmt.value)];
        if (!lost.length) {
          write();
          return;
        }
        const anyway = button(t('transfer.drops.anyway'), write, { icon: 'download' });
        mount(exportStatus, ...lost, h('div', { class: 'actions' }, anyway));
      }) as EventListener,
    },
    field(t('transfer.export.format'), fmt),
    field(t('transfer.export.password'), pw),
    h(
      'div',
      { class: 'actions' },
      button(t('transfer.export.submit'), () => {}, { kind: 'primary', type: 'submit', icon: 'download' }),
    ),
  );

  const phone = h('div', { class: 'qr-box' });
  const showPhone = () => {
    const none = nothing('google');
    if (none) {
      mount(phone, none);
      return;
    }
    const g = google();
    let i = 0;
    const step = () => {
      const c = g.codes[i];
      if (!c) {
        mount(phone);
        return;
      }
      mount(
        phone,
        h('p', { class: 'meta' }, t('transfer.phone.step', { i: i + 1, n: g.codes.length })),
        h('img', {
          class: 'qr qr-large',
          alt: t('transfer.phone.step', { i: i + 1, n: g.codes.length }),
          src: svgUrl(core.qrSvg(c)),
          width: '320',
          height: '320',
        }),
        h(
          'div',
          { class: 'actions' },
          i + 1 < g.codes.length
            ? button(
                t('transfer.phone.next'),
                () => {
                  i += 1;
                  step();
                },
                { kind: 'primary' },
              )
            : button(t('close'), () => mount(phone), {}),
        ),
        ...drops('google'),
        ...leftOut(g.left_out),
      );
    };
    step();
  };

  mount(
    main,
    h(
      'section',
      { class: 'narrow' },
      pageHead(t('transfer.title'), { href: '#/', label: t('nav.home') }),
      h(
        'section',
        { class: 'block tag-plate' },
        h('h2', {}, t('transfer.import')),
        h('p', {}, t('transfer.import.lead')),
        h(
          'label',
          { class: 'btn btn-primary file-label' },
          icon('upload'),
          h('span', {}, t('transfer.import.pick')),
          picker,
        ),
        importStatus,
        h('p', { class: 'hint' }, rich(t('transfer.ms'))),
      ),
      h(
        'section',
        { class: 'block tag-plate' },
        h('h2', {}, t('transfer.export')),
        h('p', {}, t('transfer.export.lead')),
        exportForm,
        exportStatus,
      ),
      h(
        'section',
        { class: 'block tag-plate' },
        h('h2', {}, t('transfer.phone')),
        h('p', {}, t('transfer.phone.lead')),
        h('div', { class: 'actions' }, button(t('transfer.phone.start'), showPhone, { icon: 'qr' })),
        phone,
      ),
      h(
        'section',
        { class: 'block tag-plate' },
        h('h2', {}, t('transfer.vault')),
        h('p', {}, t('transfer.vault.lead')),
        h(
          'div',
          { class: 'actions' },
          button(t('transfer.vault'), () => download('vault.otpx', v.seal(), 'application/json'), {
            icon: 'download',
          }),
        ),
      ),
    ),
  );
}
