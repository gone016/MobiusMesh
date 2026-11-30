import { contextBridge, ipcRenderer } from 'electron';

contextBridge.exposeInMainWorld('mobius', {
  request: <T = unknown>(method: string, path: string, body?: unknown): Promise<T> =>
    ipcRenderer.invoke('api:request', { method, path, body }),
  onEvent: (cb: (ev: { type: string; data: unknown }) => void) => {
    const listener = (_: unknown, payload: { type: string; data: unknown }) => cb(payload);
    ipcRenderer.on('mobius:event', listener);
    return () => ipcRenderer.removeListener('mobius:event', listener);
  },
});
