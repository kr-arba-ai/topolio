import { useRef, useState } from 'react';
import type { DeviceView } from '../api/protocol';
import { useEditor } from '../store/editor';
import { Icon } from './Icon';

/**
 * A PC's web browser. It never opens a real web page: the URL goes to the
 * simulation, the PC resolves the name with its DNS server, opens a TCP
 * connection to the server device and asks for the page with HTTP, all as
 * simulated packets. Whatever the server device sends back is shown here.
 *
 * The page is shown in a sandboxed frame without scripts, and a content
 * security policy blocks every outside request (images, styles, fonts), so
 * a page typed into a server cannot reach the real internet. Clicking a
 * link loads it through the simulation as well.
 */
const PAGE_POLICY =
  '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:">' +
  '<style>body{font-family:system-ui,sans-serif;margin:16px;line-height:1.5}</style>';

export function WebBrowser({ device }: { device: DeviceView }) {
  const state = useEditor((s) => s.browsers[device.id]);
  const { browse, browseBack } = useEditor.getState();
  const [address, setAddress] = useState(state?.url ?? 'http://');
  const frame = useRef<HTMLIFrameElement>(null);
  const page = state?.page ?? null;
  const loading = state?.loading ?? false;

  const go = (url: string) => {
    const target = url.trim();
    if (!target || target === 'http://') return;
    setAddress(target);
    browse(device.id, target);
  };

  // Keep the address bar in step with the page that was loaded.
  const shownUrl = page?.url;
  const [lastShown, setLastShown] = useState(shownUrl);
  if (shownUrl !== lastShown) {
    setLastShown(shownUrl);
    if (shownUrl) setAddress(shownUrl);
  }

  /** Links inside the page go through the simulated network too. */
  const hookLinks = () => {
    const doc = frame.current?.contentDocument;
    if (!doc || !page) return;
    doc.addEventListener('click', (e) => {
      const link = (e.target as Element | null)?.closest?.('a');
      if (!link) return;
      e.preventDefault();
      const href = link.getAttribute('href');
      if (!href || href.startsWith('#')) return;
      let next: string;
      try {
        next = new URL(href, page.url).toString();
      } catch {
        next = href;
      }
      go(next);
    });
    doc.addEventListener('submit', (e) => e.preventDefault());
  };

  return (
    <div className="browser">
      <form
        className="browser-bar"
        onSubmit={(e) => {
          e.preventDefault();
          go(address);
        }}
      >
        <button type="button" className="icon-btn" title="뒤로" disabled={!state?.back.length || loading} onClick={() => browseBack(device.id)}>
          <Icon name="arrow_back" size={18} />
        </button>
        <button
          type="button"
          className="icon-btn"
          title="새로고침"
          disabled={!page || loading}
          onClick={() => page && browse(device.id, page.url, false)}
        >
          <Icon name="refresh" size={18} />
        </button>
        <input
          className="mono"
          value={address}
          onChange={(e) => setAddress(e.target.value)}
          spellCheck={false}
          autoComplete="off"
          aria-label="주소"
          placeholder="http://www.topolio.lab 또는 http://192.168.1.20"
        />
        <button type="submit" className="btn primary" disabled={loading}>
          이동
        </button>
      </form>
      <div className="browser-status muted">
        {loading
          ? '불러오는 중… (DNS → TCP 연결 → HTTP 요청, 패킷 캡처로 볼 수 있어요)'
          : page?.status
            ? `HTTP ${page.status} · ${page.body?.length ?? 0}자`
            : page?.error
              ? '페이지를 열 수 없음'
              : '시뮬레이션 안의 웹 서버만 열 수 있어요 (실제 인터넷에는 연결되지 않아요).'}
      </div>
      <div className="browser-page">
        {page?.error && (
          <div className="browser-error">
            <Icon name="cloud_off" size={36} />
            <h3>페이지를 열 수 없어요</h3>
            <p>{page.error}</p>
            <p className="muted mono">{page.url}</p>
          </div>
        )}
        {page?.body != null && (
          <iframe
            ref={frame}
            key={`${page.url}|${page.body.length}|${page.status}`}
            title="웹 페이지"
            sandbox="allow-same-origin"
            srcDoc={PAGE_POLICY + page.body}
            onLoad={hookLinks}
          />
        )}
        {!page && !loading && (
          <div className="browser-error">
            <Icon name="public" size={36} />
            <p className="muted">주소를 입력하고 이동을 누르세요.</p>
          </div>
        )}
      </div>
    </div>
  );
}
