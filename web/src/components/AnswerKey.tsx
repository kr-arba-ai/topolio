import { useEffect, useState } from 'react';
import { create } from 'zustand';
import { ApiError, api, type CheckResult, type DeviceGrade, type GradeItem } from '../api/rest';
import { useEditor } from '../store/editor';
import { Icon } from './Icon';

/**
 * Answer key (검증값) tools, opened from the settings menu:
 * registering the solved topology and its explanation, grading the current
 * topology in a draggable window next to the explanation, and viewing the
 * current document's JSON.
 */

type Dialog = 'register' | 'json' | null;

interface CheckWindow {
  open: boolean;
  loading: boolean;
  result: CheckResult | null;
  /** No answer key yet, or the server refused. */
  error: string | null;
  missingKey: boolean;
}

interface AnswerUi {
  dialog: Dialog;
  check: CheckWindow;
  openDialog: (dialog: Dialog) => void;
  runCheck: () => Promise<void>;
  closeCheck: () => void;
}

const CLOSED: CheckWindow = { open: false, loading: false, result: null, error: null, missingKey: false };

function ids() {
  const { workspace, topologyId } = useEditor.getState();
  return [workspace, topologyId || 'default'] as const;
}

export const useAnswerUi = create<AnswerUi>((set) => ({
  dialog: null,
  check: CLOSED,
  openDialog: (dialog) => set({ dialog }),
  runCheck: async () => {
    set((s) => ({ check: { ...s.check, open: true, loading: true, error: null, missingKey: false } }));
    try {
      const result = await api.check(...ids());
      set({ check: { open: true, loading: false, result, error: null, missingKey: false } });
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      const missingKey = e instanceof ApiError && e.status === 404;
      set({ check: { open: true, loading: false, result: null, error: message, missingKey } });
    }
  },
  closeCheck: () => set({ check: CLOSED }),
}));

/** The three buttons in the settings panel. */
export function AnswerKeyMenu({ onPick }: { onPick: () => void }) {
  const { openDialog, runCheck } = useAnswerUi.getState();
  const pick = (action: () => void) => () => {
    onPick();
    action();
  };
  return (
    <div className="answer-menu">
      <span className="setting-label">실습 검증</span>
      <p className="setting-hint">정답 토폴로지와 연결 구조로 장비를 맞춰 설정을 비교해요.</p>
      <div className="answer-menu-btns">
        <button className="btn" onClick={pick(() => openDialog('register'))}>
          <Icon name="playlist_add_check" size={18} />
          검증값 등록
        </button>
        <button className="btn primary" onClick={pick(() => void runCheck())}>
          <Icon name="fact_check" size={18} />
          검증
        </button>
        <button className="btn" onClick={pick(() => openDialog('json'))}>
          <Icon name="data_object" size={18} />
          현재 문서 JSON 보기
        </button>
      </div>
    </div>
  );
}

/** Dialogs and the result window; mounted once by the editor page. */
export function AnswerKeyLayer() {
  const dialog = useAnswerUi((s) => s.dialog);
  const checkOpen = useAnswerUi((s) => s.check.open);
  return (
    <>
      {dialog === 'register' && <RegisterDialog />}
      {dialog === 'json' && <DocumentDialog />}
      {checkOpen && <CheckWindowView />}
    </>
  );
}

function Modal(props: { title: string; wide?: boolean; children: React.ReactNode; onClose: () => void }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && props.onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [props.onClose]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && props.onClose()}>
      <div className={`modal ${props.wide ? 'modal-wide' : ''}`} role="dialog" aria-modal="true" aria-label={props.title}>
        <div className="modal-head">
          <h2>{props.title}</h2>
          <button className="icon-btn" onClick={props.onClose} title="닫기" aria-label="닫기">
            <Icon name="close" size={20} />
          </button>
        </div>
        {props.children}
      </div>
    </div>
  );
}

function formatTime(seconds: number): string {
  return seconds ? new Date(seconds * 1000).toLocaleString('ko-KR') : '';
}

function RegisterDialog() {
  const close = () => useAnswerUi.getState().openDialog(null);
  const [reference, setReference] = useState('');
  const [explanation, setExplanation] = useState('');
  const [savedAt, setSavedAt] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    api.answerKey(...ids()).then(
      (key) => {
        setReference(JSON.stringify(key.reference, null, 2));
        setExplanation(key.explanation);
        setSavedAt(key.updated_at);
        setLoading(false);
      },
      (e) => {
        if (!(e instanceof ApiError && e.status === 404)) setError(e.message);
        setLoading(false);
      },
    );
  }, []);

  const fillFromCurrent = async () => {
    setError(null);
    try {
      const doc = (await api.document(...ids())) as Record<string, unknown>;
      delete doc.answer_key;
      setReference(JSON.stringify(doc, null, 2));
      setNotice('지금 캔버스의 토폴로지를 정답으로 채웠어요. 저장해야 등록돼요.');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const save = async () => {
    setError(null);
    setNotice(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(reference);
    } catch (e) {
      setError(`JSON 형식이 올바르지 않아요: ${e instanceof Error ? e.message : e}`);
      return;
    }
    setBusy(true);
    try {
      const key = await api.saveAnswerKey(...ids(), parsed, explanation);
      setSavedAt(key.updated_at);
      setNotice('검증값을 저장했어요.');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    if (!window.confirm('등록된 검증값과 해설을 삭제할까요?')) return;
    setBusy(true);
    try {
      await api.deleteAnswerKey(...ids());
      setReference('');
      setExplanation('');
      setSavedAt(null);
      setNotice('검증값을 삭제했어요.');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title="검증값 등록" wide onClose={close}>
      <div className="modal-body answer-form">
        <label htmlFor="answer-json">
          정답 토폴로지 JSON
          <span className="setting-hint">완성된 작업공간의 문서 JSON을 붙여 넣으세요. 이 작업공간 문서에 함께 저장돼요.</span>
        </label>
        <textarea
          id="answer-json"
          className="mono"
          value={reference}
          onChange={(e) => setReference(e.target.value)}
          placeholder={loading ? '불러오는 중…' : '{ "name": "...", "devices": { ... }, "links": { ... } }'}
          spellCheck={false}
          disabled={loading}
        />
        <label htmlFor="answer-explanation">
          해설
          <span className="setting-hint">검증할 때 결과와 함께 창에 보여요.</span>
        </label>
        <textarea
          id="answer-explanation"
          className="explanation"
          value={explanation}
          onChange={(e) => setExplanation(e.target.value)}
          placeholder="예) SW-1 Fa0/1: switchport trunk allowed vlan 5,6 …"
          disabled={loading}
        />
        {error && <p className="form-error">{error}</p>}
        {notice && !error && <p className="form-notice">{notice}</p>}
      </div>
      <div className="modal-foot">
        <button className="btn" onClick={fillFromCurrent} disabled={busy || loading} title="지금 캔버스의 토폴로지를 정답 JSON 칸에 넣어요">
          <Icon name="input" size={18} />
          현재 문서로 채우기
        </button>
        {savedAt !== null && (
          <button className="btn danger" onClick={remove} disabled={busy}>
            <Icon name="delete" size={18} />
            삭제
          </button>
        )}
        <span className="modal-foot-note">{savedAt ? `마지막 저장 ${formatTime(savedAt)}` : '아직 등록되지 않았어요'}</span>
        <div className="spacer" />
        <button className="btn" onClick={close}>
          닫기
        </button>
        <button className="btn primary" onClick={save} disabled={busy || loading || !reference.trim()}>
          <Icon name="save" size={18} />
          저장
        </button>
      </div>
    </Modal>
  );
}

function DocumentDialog() {
  const close = () => useAnswerUi.getState().openDialog(null);
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    api.document(...ids()).then(
      (doc) => setText(JSON.stringify(doc, null, 2)),
      (e) => setError(e.message),
    );
  }, []);

  const copy = async () => {
    if (text === null) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Clipboard API needs a secure context; fall back to a hidden field.
      const area = document.createElement('textarea');
      area.value = text;
      document.body.appendChild(area);
      area.select();
      document.execCommand('copy');
      area.remove();
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  };

  const download = () => {
    if (text === null) return;
    const [ws, topo] = ids();
    const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `${ws}-${topo}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <Modal title="현재 문서 JSON" wide onClose={close}>
      <div className="modal-body">
        {error && <p className="form-error">{error}</p>}
        <pre className="json-view">{text ?? (error ? '' : '불러오는 중…')}</pre>
      </div>
      <div className="modal-foot">
        <span className="modal-foot-note">{text !== null && `${new Blob([text]).size.toLocaleString()} bytes`}</span>
        <div className="spacer" />
        <button className="btn" onClick={download} disabled={text === null}>
          <Icon name="download" size={18} />
          다운로드
        </button>
        <button className="btn primary" onClick={copy} disabled={text === null}>
          <Icon name={copied ? 'check' : 'content_copy'} size={18} />
          {copied ? '복사됨' : '복사'}
        </button>
      </div>
    </Modal>
  );
}

/** The draggable "검증 결과 · 해설" window. */
function CheckWindowView() {
  const check = useAnswerUi((s) => s.check);
  const { closeCheck, runCheck, openDialog } = useAnswerUi.getState();
  const [pos, setPos] = useState(() => ({ x: Math.max(16, window.innerWidth - 940), y: 72 }));

  const startDrag = (e: React.MouseEvent) => {
    if ((e.target as HTMLElement).closest('button')) return;
    e.preventDefault();
    const dx = e.clientX - pos.x;
    const dy = e.clientY - pos.y;
    const onMove = (m: MouseEvent) =>
      setPos({
        x: Math.min(window.innerWidth - 80, Math.max(0, m.clientX - dx)),
        y: Math.min(window.innerHeight - 40, Math.max(0, m.clientY - dy)),
      });
    const onUp = () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  };

  const report = check.result?.report;
  return (
    <div className="window check-window" style={{ left: pos.x, top: pos.y }} role="dialog" aria-label="검증 결과 · 해설">
      <div className="window-title" onMouseDown={startDrag}>
        <Icon name="fact_check" size={20} />
        <span>검증 결과 · 해설</span>
        {report && (
          <span className={`grade-badge ${report.passed ? 'pass' : 'fail'}`}>
            {report.passed ? '정답' : '오답'} · {report.correct}/{report.total}
          </span>
        )}
        <div className="spacer" />
        <button className="btn btn-sm" onClick={() => void runCheck()} disabled={check.loading} title="지금 상태로 다시 검증">
          <Icon name="refresh" size={16} />
          다시 검증
        </button>
        <button className="icon-btn" onClick={closeCheck} title="닫기" aria-label="닫기">
          <Icon name="close" size={18} />
        </button>
      </div>
      {check.loading && !check.result && <div className="check-empty">검증하는 중…</div>}
      {check.error && (
        <div className="check-empty">
          <Icon name={check.missingKey ? 'playlist_add' : 'error'} size={32} />
          <p>{check.error}</p>
          {check.missingKey && (
            <button
              className="btn primary"
              onClick={() => {
                closeCheck();
                openDialog('register');
              }}
            >
              검증값 등록
            </button>
          )}
        </div>
      )}
      {check.result && !check.error && (
        <div className={`check-body ${check.loading ? 'stale' : ''}`}>
          <section className="check-results">
            <ResultSummary result={check.result} />
          </section>
          <section className="check-explanation">
            <h3>해설</h3>
            {check.result.explanation.trim() ? (
              <div className="explanation-text">{check.result.explanation}</div>
            ) : (
              <p className="setting-hint">등록된 해설이 없어요.</p>
            )}
          </section>
        </div>
      )}
    </div>
  );
}

function ResultSummary({ result }: { result: CheckResult }) {
  const r = result.report;
  const wrong = r.total - r.correct;
  return (
    <>
      <div className={`check-verdict ${r.passed ? 'pass' : 'fail'}`}>
        <Icon name={r.passed ? 'check_circle' : 'cancel'} size={26} />
        <div>
          <strong>{r.passed ? '정답이에요!' : '아직 정답과 달라요'}</strong>
          <p>
            설정 {r.total}개 중 {r.correct}개 일치
            {wrong > 0 && ` · ${wrong}개 다름`}
            {r.topology_issues.length > 0 && ` · 구성 문제 ${r.topology_issues.length}개`}
          </p>
        </div>
      </div>
      {r.topology_issues.length > 0 && (
        <div className="check-issues">
          <h4>
            <Icon name="hub" size={16} /> 장비·케이블 구성
          </h4>
          <ul>
            {r.topology_issues.map((issue, i) => (
              <li key={i}>
                <Icon name="close" size={14} /> {issue}
              </li>
            ))}
          </ul>
        </div>
      )}
      {r.devices.map((d) => (
        <DeviceResult key={`${d.reference}-${d.current}`} device={d} />
      ))}
    </>
  );
}

function DeviceResult({ device }: { device: DeviceGrade }) {
  const wrong = device.items.filter((i) => !i.ok).length;
  // Devices with mistakes start open; correct ones can be expanded.
  const [open, setOpen] = useState(wrong > 0);
  useEffect(() => setOpen(wrong > 0), [wrong]);
  return (
    <div className={`check-device ${device.ok ? 'ok' : 'bad'}`}>
      <button className="check-device-head" onClick={() => setOpen(!open)} aria-expanded={open}>
        <Icon name={open ? 'expand_more' : 'chevron_right'} size={18} />
        <Icon name={device.ok ? 'check_circle' : 'cancel'} size={18} className="state" />
        <strong>{device.current}</strong>
        {device.reference !== device.current && <small>정답 파일의 {device.reference}</small>}
        <div className="spacer" />
        <small>{device.items.length === 0 ? '확인할 설정 없음' : wrong ? `${wrong}개 다름` : `${device.items.length}개 일치`}</small>
      </button>
      {open && device.items.length > 0 && (
        <ul className="check-items">
          {device.items.map((item, i) => (
            <ItemRow key={i} item={item} />
          ))}
        </ul>
      )}
    </div>
  );
}

function ItemRow({ item }: { item: GradeItem }) {
  return (
    <li className={item.ok ? 'ok' : 'bad'}>
      <Icon name={item.ok ? 'check' : 'close'} size={16} className="state" />
      <span className="scope">{item.scope}</span>
      <span className="lines">
        {item.ok && <code>{item.expected}</code>}
        {!item.ok && item.expected && (
          <>
            <span className="label">필요</span> <code>{item.expected}</code>
            <br />
            <span className="label">현재</span> {item.actual ? <code>{item.actual}</code> : <em>없음</em>}
          </>
        )}
        {!item.ok && !item.expected && (
          <>
            <span className="label">불필요</span> <code>{item.actual}</code>
          </>
        )}
      </span>
    </li>
  );
}
