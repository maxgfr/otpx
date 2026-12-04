// The file of a `file` remote, through the File System Access API (Chrome and Edge).
// An existing file is opened, never saved over: Chromium truncates a file chosen in a save
// picker before the page can read it, and the first sync would then write over the lost copy.

type Permission = 'granted' | 'denied' | 'prompt';

interface PermissionHandle {
  queryPermission?: (o: { mode: 'readwrite' }) => Promise<Permission>;
  requestPermission?: (o: { mode: 'readwrite' }) => Promise<Permission>;
}

/** The pickers a scope (the window) may offer. */
export interface FilePickers {
  showOpenFilePicker?: (o: unknown) => Promise<FileSystemFileHandle[]>;
  showSaveFilePicker?: (o: unknown) => Promise<FileSystemFileHandle>;
}

const types = [{ description: 'otpx vault', accept: { 'application/json': ['.otpx'] } }];

function scopeOf(scope?: FilePickers): FilePickers {
  return scope ?? (globalThis as unknown as FilePickers);
}

/** Which of the two actions this browser offers. */
export function filePickers(scope?: FilePickers): { open: boolean; create: boolean } {
  const s = scopeOf(scope);
  return {
    open: typeof s.showOpenFilePicker === 'function',
    create: typeof s.showSaveFilePicker === 'function',
  };
}

/** Read and write access to `handle`, asked for when not granted yet; throws when refused. */
export async function ensureWriteAccess(handle: FileSystemFileHandle | undefined): Promise<void> {
  const h = handle as (FileSystemFileHandle & PermissionHandle) | undefined;
  if (!h?.requestPermission) return;
  if ((await h.queryPermission?.({ mode: 'readwrite' })) === 'granted') return;
  if ((await h.requestPermission({ mode: 'readwrite' })) !== 'granted')
    throw new Error('file access not granted');
}

/** An existing vault file, opened as it is (its content is merged at the first sync). */
export async function pickExistingFile(scope?: FilePickers): Promise<FileSystemFileHandle> {
  const s = scopeOf(scope);
  if (!s.showOpenFilePicker) throw new Error('this browser cannot open files for sync');
  const [handle] = await s.showOpenFilePicker.call(s, { types, multiple: false });
  if (!handle) throw new DOMException('The user aborted a request.', 'AbortError');
  const h = handle as FileSystemFileHandle & PermissionHandle;
  if (h.requestPermission && (await h.queryPermission?.({ mode: 'readwrite' })) !== 'granted') {
    // Asking can fail when the picker outlived the click's user activation: the next sync
    // asks again. Only an explicit refusal stops here.
    const state = await h.requestPermission({ mode: 'readwrite' }).catch((): Permission => 'prompt');
    if (state === 'denied') throw new Error('file access not granted');
  }
  return handle;
}

/** A new vault file. Choosing an existing file here replaces it (the browser says so first). */
export async function createNewFile(scope?: FilePickers): Promise<FileSystemFileHandle> {
  const s = scopeOf(scope);
  if (!s.showSaveFilePicker) throw new Error('this browser cannot create files for sync');
  return s.showSaveFilePicker.call(s, { suggestedName: 'vault.otpx', types });
}
