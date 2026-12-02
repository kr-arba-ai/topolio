import { create } from 'zustand';
import type { User } from '../api/protocol';
import { api } from '../api/rest';

interface SessionState {
  /** `undefined` while the first check is running, `null` when logged out. */
  user: User | null | undefined;
  /** Asks the server who is logged in (the session cookie decides). */
  refresh: () => Promise<void>;
  setUser: (user: User | null) => void;
  logout: () => Promise<void>;
}

/** The logged-in user, shared by every page. */
export const useSession = create<SessionState>()((set) => ({
  user: undefined,
  refresh: async () => {
    try {
      set({ user: await api.me() });
    } catch {
      set({ user: null });
    }
  },
  setUser: (user) => set({ user }),
  logout: async () => {
    await api.logout().catch(() => {});
    set({ user: null });
  },
}));
