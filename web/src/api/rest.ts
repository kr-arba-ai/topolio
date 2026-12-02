// HTTP API for accounts and workspaces. Mirrors crates/server/src/main.rs.

import type { User } from './protocol';

/** An SNS login the server has a client id for. */
export interface AuthProvider {
  id: string;
  name: string;
}

export interface Workspace {
  id: string;
  name: string;
  /** Unix seconds. */
  created_at: number;
}

/** A failed request, with the server's message. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, '서버에 연결할 수 없습니다.');
  }
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, data.error ?? `요청 실패 (${res.status})`);
  return data as T;
}

export const api = {
  /** The logged-in user, or null. */
  me: () => request<User>('GET', '/api/me').catch((e) => (e instanceof ApiError && e.status === 401 ? null : Promise.reject(e))),
  login: (username: string, password: string) => request<User>('POST', '/api/auth/login', { username, password }),
  signup: (username: string, password: string, display_name: string) =>
    request<User>('POST', '/api/auth/signup', { username, password, display_name }),
  logout: () => request<void>('POST', '/api/auth/logout'),
  providers: () => request<AuthProvider[]>('GET', '/api/auth/providers'),
  workspaces: () => request<Workspace[]>('GET', '/api/workspaces'),
  createWorkspace: (name: string) => request<Workspace>('POST', '/api/workspaces', { name }),
  renameWorkspace: (id: string, name: string) =>
    request<Workspace>('PATCH', `/api/workspaces/${encodeURIComponent(id)}`, { name }),
  workspace: (id: string) => request<Workspace>('GET', `/api/workspaces/${encodeURIComponent(id)}`),
};

/** Every workspace has one topology for now. */
export const MAIN_TOPOLOGY = 'default';

export function editorPath(workspace: string): string {
  return `/w/${encodeURIComponent(workspace)}/t/${MAIN_TOPOLOGY}`;
}
