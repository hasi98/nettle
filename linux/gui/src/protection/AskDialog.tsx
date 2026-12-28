// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useRef, useState } from "react";
import { LockDialog } from "../lock/LockDialog";
import { lockState } from "../lock/logic";
import { refreshLock, useLock } from "../lock/useLock";
import { openView } from "../nav";
import { localProtection, onQuestion } from "../remoteApi";
import { Dialog } from "../remote/ui";
import "../remote/remote.css";
import { AppMark } from "../ui";
import { afterAnswer, publisherText, SETTLE_MS, shownPath, targetText } from "./logic";
import "./protection.css";
import { messageOf, usePart } from "./useProtection";

/**
 * Opens after a click on the notification about a new program. The notification itself has no buttons
 * for an answer, because it can disappear or be clicked by accident.
 */
export function AskDialog() {
  const [opened, setOpened] = useState<{ path: string | null; turn: number } | null>(null);
  useEffect(() => onQuestion(path => setOpened(o => ({ path, turn: (o?.turn ?? 0) + 1 }))), []);
  return opened && <Questions key={opened.turn} first={opened.path} onClose={() => setOpened(null)} />;
}

/** One after the other. Nothing is allowed without a click on Allow. */
function Questions({ first, onClose }: { first: string | null; onClose: () => void }) {
  const [again, setAgain] = useState(0);
  const part = usePart("question", localProtection.ask, true, again);
  const { lock, now } = useLock();
  const [unlocking, setUnlocking] = useState(false);
  const [untilRestart, setUntilRestart] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [hint, setHint] = useState("");
  const [settled, setSettled] = useState(false);
  const block = useRef<HTMLButtonElement>(null);
  const answered = useRef(new Set<string>());

  const waiting = part.data?.on ? part.data.waiting : [];
  // An answered program can ask again, but only after the list was loaded without it.
  useEffect(() => { for (const p of answered.current) if (!waiting.some(q => q.path === p)) answered.current.delete(p); }, [part.data]);
  const queue = waiting.filter(q => !answered.current.has(q.path));
  // The question on screen stays until it is answered, also when others come.
  const at = useRef(first ?? "");
  const question = queue.find(q => q.path === at.current) ?? queue[0];
  const path = question?.path ?? "";
  if (path) at.current = path;
  const locked = lock !== null && lockState(lock, now) === "closed";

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

  // Answered elsewhere, turned off, or the service does not answer: the page shows which.
  const nothing = !question && !hint && (part.data !== null || part.problem !== "");
  useEffect(() => {
    if (!nothing) return;
    openView("firewall", { tab: "protection" });
    onClose();
  }, [nothing]);

  const answer = async (allow: boolean) => {
    if (!question || !settled || busy) return;
    setBusy(true);
    setError("");
    setHint("");
    try {
      await localProtection.answer(question.path, allow, untilRestart);
      answered.current.add(question.path);
      if (allow) setHint(afterAnswer(question.name, true, untilRestart));
      else if (queue.length === 1) onClose();
    } catch (e) {
      const text = messageOf(e);
      setError(text);
      // The app opens the unlock dialog by itself.
      if (text.includes("Nettle is locked")) void refreshLock();
    }
    setBusy(false);
    setAgain(n => n + 1);
  };

  if (!question) return !hint ? null : (
    <Dialog key="hint" title="Allowed" onClose={onClose}>
      <p role="status">{hint}</p>
      <div className="rm-actions"><button type="button" className="rm-btn rm-primary" data-focus onClick={onClose}>Close</button></div>
    </Dialog>
  );
  const { name, publisher } = question;
  return (
    <Dialog key="ask" alert onClose={onClose} title={<span className="pt-question" title={name}>Allow “{name}” to use the internet?</span>}>
      <div className="pt-asked">
        <AppMark key={path} exePath={path} name={name} size={32} />
        <p className="rm-path" tabIndex={shownPath(path).length > 120 ? 0 : undefined}>{shownPath(path)}</p>
      </div>
      {publisher && <p>{publisherText(publisher)}</p>}
      <p>It is new on this PC and blocked until you allow it. It wants to reach {targetText(question)}.</p>
      {error && <p role="alert" className="rm-error">{error}</p>}
      {locked && <p>Nettle is locked. Unlock it to answer.</p>}
      <div className="rm-actions pt-actions">
        {!locked && <label className="pt-check"><input type="checkbox" checked={untilRestart} onChange={e => setUntilRestart(e.target.checked)} />Until restart</label>}
        {queue.length > 1 && <small>1 of {queue.length}</small>}
        <button type="button" className="rm-btn" title="It stays blocked, and the question stays in Firewall, Protection" onClick={onClose}>Decide later</button>
        {locked ? <button type="button" className="rm-btn rm-primary" onClick={() => setUnlocking(true)}>Unlock…</button> : <>
          <button ref={block} type="button" data-focus className="rm-btn" aria-disabled={!settled || busy} onClick={() => void answer(false)}>Block</button>
          <button type="button" className="rm-btn" aria-disabled={!settled || busy} onClick={() => void answer(true)}>Allow</button>
        </>}
      </div>
      {unlocking && lock && <LockDialog task="open" lock={lock} onClose={() => { setUnlocking(false); void refreshLock(); }} />}
    </Dialog>
  );
}
