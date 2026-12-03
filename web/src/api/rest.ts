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

/** The answer key (검증값) stored in a topology document. */
export interface AnswerKey {
  /** The solved topology document. */
  reference: unknown;
  explanation: string;
  /** Unix seconds. */
  updated_at: number;
}

/** One graded setting. Only `expected`: missing; only `actual`: should not be there. */
export interface GradeItem {
  scope: string;
  expected: string | null;
  actual: string | null;
  ok: boolean;
}

export interface DeviceGrade {
  reference: string;
  current: string;
  kind: string;
  ok: boolean;
  items: GradeItem[];
}

export interface GradeReport {
  passed: boolean;
  matched: { reference: string; current: string }[];
  topology_issues: string[];
  devices: DeviceGrade[];
  total: number;
  correct: number;
}

export interface CheckResult {
  report: GradeReport;
  explanation: string;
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
  /** The topology document as it is now, including its answer key. */
  document: (ws: string, topo: string) => request<unknown>('GET', `${topologyPath(ws, topo)}/document`),
  answerKey: (ws: string, topo: string) => request<AnswerKey>('GET', `${topologyPath(ws, topo)}/answer-key`),
  /** `reference` may be the JSON text; the server checks it is a topology. */
  saveAnswerKey: (ws: string, topo: string, reference: unknown, explanation: string) =>
    request<AnswerKey>('PUT', `${topologyPath(ws, topo)}/answer-key`, { reference, explanation }),
  deleteAnswerKey: (ws: string, topo: string) => request<void>('DELETE', `${topologyPath(ws, topo)}/answer-key`),
  check: (ws: string, topo: string) => request<CheckResult>('POST', `${topologyPath(ws, topo)}/check`),
};

function topologyPath(ws: string, topo: string): string {
  return `/api/workspaces/${encodeURIComponent(ws)}/topologies/${encodeURIComponent(topo)}`;
}

/** Every workspace has one topology for now. */
export const MAIN_TOPOLOGY = 'default';

export function editorPath(workspace: string): string {
  return `/w/${encodeURIComponent(workspace)}/t/${MAIN_TOPOLOGY}`;
}
