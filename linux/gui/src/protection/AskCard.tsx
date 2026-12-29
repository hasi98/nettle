// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useRef, useState } from "react";
import { formatTime } from "../format";
import { Confirm } from "../remote/ui";
import { Icon } from "../ui";
import {
  afterAnswer, answerText, askStatus, findAnswers, publisherText, SETTLE_MS, shownPath, targetText, triesText, type Answer, type Ask, type Question,
} from "./logic";
import { Card, useChange, type ProtectionPlace } from "./Card";
import type { Part } from "./useProtection";

/** More rows than this only make the window slow. Search finds the rest. */
const MAX_ROWS = 200;

export function AskCard({ part, place }: { part: Part<Ask>; place: ProtectionPlace }) {
  const { api, canChange, computer } = place;
  const ask = part.data;
  const { busy, failed, change } = useChange(part.reload);
  const [notice, setNotice] = useState("");
  const [confirm, setConfirm] = useState(false);
  const waiting = ask?.on ? ask.waiting : [];

  // When a row goes away, the next one moves under the pointer. A second click must not answer it.
  const moved = useRef(0);
  const shown = waiting.map(q => q.path).join("\n");
  useEffect(() => { moved.current = Date.now(); }, [shown]);

  const answer = async (q: { path: string; name: string }, allow: boolean, untilRestart: boolean) => {
    if (busy || Date.now() - moved.current < SETTLE_MS) return;
    setNotice("");
    if (await change(() => api.answer(q.path, allow, untilRestart))) setNotice(afterAnswer(q.name, allow, untilRestart));
  };
  const toggle = () => {
    setNotice("");
    if (place.server && !ask!.on) setConfirm(true);
    else void change(() => api.setAsk(!ask!.on));
  };

  return (
    <Card title="Ask before connecting" about="A program that is new on this computer cannot use the internet until you allow it."
      part={part} on={ask?.on ?? false} status={ask && askStatus(ask)} busy={busy} failed={failed} canChange={canChange} onToggle={toggle}>
      {ask && !ask.on && ask.available && <p>When you turn this on, all programs that Nettle has already seen {computer === null ? "here" : "there"} stay allowed. Only programs that come later are asked about.</p>}
      {ask?.on && place.quiet && <p>Desktop notifications are off, so new questions only show here.</p>}
      <div role="status">{notice && <p className="pt-good">{notice}</p>}</div>
      {waiting.length > 0 && (
        <ul className="ar-list" aria-label="Programs that wait for an answer">
          {waiting.map(q => <Waiting key={q.path} question={q} place={place} busy={busy} onAnswer={(allow, untilRestart) => void answer(q, allow, untilRestart)} />)}
        </ul>
      )}
      {ask && ask.answers.length > 0 && <Answers answers={ask.answers} place={place} busy={busy}
        onAnswer={(a, allow) => void answer(a, allow, false)}
        onForget={a => { setNotice(""); void change(() => api.forget(a.path)).then(ok => { if (ok) setNotice(`Nettle asks about ${a.name} again when it connects.`); }); }} />}
      {confirm && (
        <Confirm title={`Ask before connecting on ${computer}?`} action="Turn on" onClose={() => setConfirm(false)}
          onConfirm={() => api.setAsk(true)} onDone={() => { setConfirm(false); part.reload(); }}>
          <span className="pt-lines">
            <span>Programs that Nettle has already seen there stay allowed. A new one, such as a backup or an update script, cannot use the internet until someone answers.</span>
            <span>Nobody may be at the screen of a server. Its questions show on this page, without a notification on this PC.</span>
            <span>The SSH server always stays reachable. You can turn this off again with the same switch.</span>
          </span>
        </Confirm>
      )}
    </Card>
  );
}

function Waiting({ question: q, place, busy, onAnswer }: {
  question: Question; place: ProtectionPlace; busy: boolean; onAnswer: (allow: boolean, untilRestart: boolean) => void;
}) {
  const [untilRestart, setUntilRestart] = useState(false);
  return (
    <li className="pt-ask">
      <span className="ar-marks" aria-hidden="true">{place.icon(q.name, q.path)}</span>
      <div className="ar-text">
        <strong>{q.name}</strong>
        {(q.publisher || place.os === "windows") && <small className={q.publisher ? undefined : "pt-unknown"}>{publisherText(q.publisher)}</small>}
        <small className="rm-path">{shownPath(q.path)}</small>
        <small>Wants to reach {targetText(q)}. {triesText(q.tries)}{q.last && `, last at ${formatTime(q.last)}`}.</small>
      </div>
      {place.canChange && (
        <div className="pt-answer">
          <div className="ar-actions">
            <button type="button" className="rm-btn" disabled={busy} aria-label={`Block ${q.name}`} onClick={() => onAnswer(false, untilRestart)}>Block</button>
            <button type="button" className="rm-btn rm-primary" disabled={busy} aria-label={`Allow ${q.name}`} onClick={() => onAnswer(true, untilRestart)}>Allow</button>
          </div>
          <label className="pt-check"><input type="checkbox" checked={untilRestart} onChange={e => setUntilRestart(e.target.checked)} aria-label={`Until restart only: ${q.name}`} />Until restart</label>
        </div>
      )}
    </li>
  );
}

function Answers({ answers, place, busy, onAnswer, onForget }: {
  answers: Answer[]; place: ProtectionPlace; busy: boolean; onAnswer: (a: Answer, allow: boolean) => void; onForget: (a: Answer) => void;
}) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  const found = open ? findAnswers(answers, search) : [];
  return (
    <details className="pt-answers" onToggle={e => setOpen(e.currentTarget.open)}>
      <summary>Programs with an answer ({answers.length})</summary>
      {open && <>
        <label className="rm-search"><Icon path="M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6" size={13} />
          <input type="search" aria-label="Search programs with an answer" placeholder="Search programs…" autoComplete="off" spellCheck={false} value={search} onChange={e => setSearch(e.target.value)} /></label>
        <ul className="ar-list pt-scroll">
          {found.slice(0, MAX_ROWS).map(a => (
            <li key={a.path} className="ar-row">
              <span className="ar-marks" aria-hidden="true">{place.icon(a.name, a.path)}</span>
              <div className="ar-text"><strong>{a.name}</strong><small className="rm-path">{shownPath(a.path)}</small></div>
              <div className="ar-state"><span className={a.allow ? undefined : "rm-red"}>{answerText(a)}</span></div>
              {place.canChange && (
                <div className="ar-actions">
                  <button type="button" className="rm-btn" disabled={busy} aria-label={`${a.allow ? "Block" : "Allow"} ${a.name}`} onClick={() => onAnswer(a, !a.allow)}>{a.allow ? "Block" : "Allow"}</button>
                  <button type="button" className="rm-btn" disabled={busy} aria-label={`Ask again about ${a.name}`} title="Forget the answer and ask at the next connection" onClick={() => onForget(a)}>Ask again</button>
                </div>
              )}
            </li>
          ))}
          {!found.length && <li className="ar-nothing">No program matches your search.</li>}
          {found.length > MAX_ROWS && <li className="ar-nothing">Showing {MAX_ROWS} of {found.length} programs. Search to find the others.</li>}
        </ul>
      </>}
    </details>
  );
}
