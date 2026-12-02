import type { ClientMsg, ServerMsg } from './protocol';

export type ConnectionStatus = 'connecting' | 'open' | 'closed';

/**
 * WebSocket to one topology session, reconnecting with backoff.
 * The server sends a fresh snapshot on every (re)connect.
 */
export class Connection {
  private socket: WebSocket | null = null;
  private retryMs = 500;
  private retryTimer: number | undefined;
  private stopped = false;

  constructor(
    private readonly url: string,
    private readonly onMessage: (msg: ServerMsg) => void,
    private readonly onStatus: (status: ConnectionStatus) => void,
  ) {
    this.open();
  }

  send(msg: ClientMsg): boolean {
    if (this.socket?.readyState !== WebSocket.OPEN) return false;
    this.socket.send(JSON.stringify(msg));
    return true;
  }

  close() {
    this.stopped = true;
    window.clearTimeout(this.retryTimer);
    this.socket?.close();
  }

  private open() {
    this.onStatus('connecting');
    const socket = new WebSocket(this.url);
    this.socket = socket;

    socket.onopen = () => {
      this.retryMs = 500;
      this.onStatus('open');
    };
    socket.onmessage = (e) => {
      try {
        this.onMessage(JSON.parse(e.data) as ServerMsg);
      } catch (err) {
        console.error('bad message from server', err);
      }
    };
    socket.onclose = () => {
      if (this.stopped) return;
      this.onStatus('closed');
      this.retryTimer = window.setTimeout(() => this.open(), this.retryMs);
      this.retryMs = Math.min(this.retryMs * 2, 8000);
    };
  }
}

export function topologySocketUrl(workspace: string, topology: string): string {
  const scheme = location.protocol === 'https:' ? 'wss' : 'ws';
  const ws = encodeURIComponent(workspace);
  const id = encodeURIComponent(topology);
  return `${scheme}://${location.host}/ws/workspaces/${ws}/topologies/${id}`;
}
