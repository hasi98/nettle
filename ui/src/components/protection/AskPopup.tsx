// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useRef, useState } from "react";
import { askPopup, localProtection, lockApi } from "../../remoteApi";
import type { LockStatus } from "../../remoteTypes";
import { AppIcon } from "../AppIcon";
import { lockState } from "../lock/logic";
import { usePopupTheme } from "../ToastPopupView";
import "../remote/remote.css";
import { afterAnswer, publisherText, SETTLE_MS, shownPath, targetText } from "./logic";
import "./protection.css";
import { messageOf, usePart } from "./useProtection";

/** How long the hint after an allowed program stays. */
const HINT_MS = 4500;

/** Asks about new programs, one after the other. Nothing is allowed without a click on Allow. */
export function AskPopup() {
  usePopupTheme();
  const [again, setAgain] = useState(0);
  const [later, setLater] = useState<string[] | null>(null);
  const [lock, setLock] = useState<LockStatus | null>(null);
  const part = usePart("popup ask", localProtection.ask, true, again);
  const [untilRestart, setUntilRestart] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [hint, setHint] = useState("");
  const [settled, setSettled] = useState(false);
  const block = useRef<HTMLButtonElement>(null);
  const answered = useRef(new Set<string>());

  useEffect(() => {
    const load = () => {
      setAgain(n => n + 1);
      askPopup.later().then(setLater, () => setLater([]));
      lockApi.status().then(setLock, () => setLock(null));
    };
    load();
    const stops = [askPopup.onChange(load), lockApi.onChange(load, () => {})];
    return () => stops.forEach(stop => stop());
  }, []);

  const waiting = part.data?.on ? part.data.waiting : [];
  // An answered program can ask again, but only after the list was loaded without it.
  useEffect(() => { for (const p of answered.current) if (!waiting.some(q => q.path === p)) answered.current.delete(p); }, [part.data]);
  const queue = later === null ? [] : waiting.filter(q => !later.includes(q.path) && !answered.current.has(q.path));
  // The question on screen stays until it is answered, also when others come.
  const at = useRef("");
  const question = queue.find(q => q.path === at.current) ?? queue[0];
  const path = question?.path ?? "";
  at.current = path;
  const count = queue.length;
  const locked = lock !== null && lockState(lock, Date.now() / 1000) === "closed";

  // Someone who types or clicks at this moment did not mean this question.
  useEffect(() => {
    setSettled(false);
    setUntilRestart(false);
    setError("");
    if (!path) return;
    block.current?.focus();
    const timer = setTimeout(() => setSettled(true), SETTLE_MS);
    return () => clearTimeout(timer);
  }, [path, locked]);

  const putOff = () => waiting.map(q => q.path).filter(p => !answered.current.has(p));
  const done = part.data !== null && later !== null && count === 0;
  useEffect(() => {
    if (!done) return;
    const timer = setTimeout(() => void askPopup.close(putOff()), hint ? HINT_MS : 0);
    return () => clearTimeout(timer);
  }, [done, hint]);

  const openNettle = (unlock: boolean) => void askPopup.openNettle(unlock, putOff());
  const answer = async (allow: boolean) => {
    if (!question || !settled || busy) return;
    setBusy(true);
    setError("");
    setHint("");
    try {
      await localProtection.answer(question.path, allow, untilRestart);
      answered.current.add(question.path);
      if (allow) setHint(afterAnswer(question.name, true, untilRestart));
    } catch (e) {
      const text = messageOf(e);
      if (text.includes("Nettle is locked")) openNettle(true);
      else setError(text);
    }
    setBusy(false);
    setAgain(n => n + 1);
  };

  if (!question) {
    if (hint) return <div className="pt-popup"><p role="status">{hint}</p></div>;
    if (!part.problem) return null;
    return (
      <div className="pt-popup">
        <p role="alert">A new program was blocked, but the question could not be loaded. {part.problem}</p>
        <footer><span /><button type="button" className="rm-btn" onClick={() => void askPopup.close([])}>Close</button>
          <button type="button" className="rm-btn rm-primary" onClick={() => openNettle(false)}>Open Nettle</button></footer>
      </div>
    );
  }
  const { name, publisher } = question;
  return (
    <div className="pt-popup" role="alertdialog" aria-labelledby="ask-title" aria-describedby="ask-path ask-target"
      onKeyDown={e => { if (e.key === "Escape") void askPopup.close(putOff()); }}>
      <header>
        <AppIcon key={path} exePath={path} name={name} size={32} />
        <div className="pt-title">
          <h1 id="ask-title">Allow “{name}” to use the internet?</h1>
          <small className={publisher ? undefined : "pt-unknown"}>{publisherText(publisher)}</small>
        </div>
        {count > 1 && <small>1 of {count}</small>}
        <button type="button" className="pt-close" title="Decide later" aria-label="Decide later. The program stays blocked." onClick={() => void askPopup.close(putOff())}>✕</button>
      </header>
      <p id="ask-path" className="rm-path" tabIndex={shownPath(path).length > 120 ? 0 : undefined}>{shownPath(path)}</p>
      <p id="ask-target" className="pt-target">It is new on this PC and blocked until you allow it. It wants to reach {targetText(question)}.</p>
      {error && <p role="alert" className="rm-error">{error}</p>}
      {locked ? (
        <footer>
          <small>Nettle is locked.</small>
          <button type="button" className="rm-btn" onClick={() => void askPopup.close(putOff())}>Later</button>
          <button type="button" className="rm-btn rm-primary" onClick={() => openNettle(true)}>Unlock to answer</button>
        </footer>
      ) : (
        <footer>
          <label className="pt-check"><input type="checkbox" checked={untilRestart} onChange={e => setUntilRestart(e.target.checked)} />Until restart</label>
          <button ref={block} type="button" data-default className="rm-btn" aria-disabled={!settled || busy} onClick={() => void answer(false)}>Block</button>
          <button type="button" className="rm-btn" aria-disabled={!settled || busy} onClick={() => void answer(true)}>Allow</button>
        </footer>
      )}
    </div>
  );
}
