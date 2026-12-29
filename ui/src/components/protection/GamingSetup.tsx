// SPDX-License-Identifier: GPL-3.0-or-later
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { Dialog, useAction } from "../remote/ui";
import "../remote/remote.css";
import { getModes, getPriorities, saveMode, startMode, type Mode } from "../../modesApi";
import { applyChoices, key, suggestions } from "./gameDetection";
import { gamingWarning, hasSpeeds } from "./modeLogic";
import type { AppSummary } from "../../types";
import "./gamingSetup.css";

type Request = { configureOnly?: boolean; regular?: () => void };
const GamingContext = createContext<(request?: Request) => void>(() => {});
export const useGamingSetup = () => useContext(GamingContext);
const first = async () => isTauri() ? invoke<boolean>("gaming_setup_needed") : !localStorage.getItem("gaming-reviewed");
const finish = async () => isTauri() ? invoke("finish_gaming_setup") : localStorage.setItem("gaming-reviewed", "1");

export function GamingProvider({ apps, children }: { apps: AppSummary[]; children: ReactNode }) {
  const [request, setRequest] = useState<Request | null>(null);
  const [error, setError] = useState("");
  async function open(options: Request = {}) {
    setError("");
    try {
      if (options.configureOnly || await first()) setRequest(options);
      else if (options.regular) options.regular();
      else await startMode({ id: "gaming", minutes: null });
    } catch (e) { setError(String(e)); }
  }
  useEffect(() => {
    if (!isTauri()) return;
    let disposed = false;
    const receive = async () => {
      if (!disposed && await invoke<boolean>("take_gaming_request")) setRequest({});
    };
    const listener = listen("nettle:gaming-request", receive);
    void listener.then(receive);
    return () => { disposed = true; void listener.then(off => off()); };
  }, []);
  return <GamingContext.Provider value={open}>
    {children}
    {error && <button className="nm-error" onClick={() => setError("")}>{error} ×</button>}
    {request && <Setup apps={apps} configureOnly={!!request.configureOnly} close={() => setRequest(null)} />}
  </GamingContext.Provider>;
}

function Setup({ apps, configureOnly, close }: { apps: AppSummary[]; configureOnly: boolean; close: () => void }) {
  const [mode, setMode] = useState<Mode | null>(null);
  const [paths, setPaths] = useState<string[]>([]);
  const [games, setGames] = useState<string[]>([]);
  const [voice, setVoice] = useState<string[]>([]);
  const [auto, setAuto] = useState(false);
  const [ready, setReady] = useState(false);
  const [minutes, duration] = useState(0);
  const [failed, setFailed] = useState("");
  const { busy, error, run } = useAction();
  useEffect(() => {
    let disposed = false;
    const detected = isTauri() ? invoke<string[]>("discover_games").catch(() => []) : Promise.resolve(
      import.meta.env.DEV ? ["D:/Riot Games/VALORANT/live/ShooterGame/Binaries/Win64/VALORANT-Win64-Shipping.exe","C:/Discord/Discord.exe","C:/TeamSpeak/ts3client_win64.exe"] : []);
    void Promise.all([getModes(), getPriorities().catch(() => null), detected]).then(([state, speeds, found]) => {
      if (disposed) return;
      const gaming = state.modes.find(m => m.id === "gaming");
      if (!gaming) throw new Error("Gaming mode is unavailable.");
      setPaths(found); setReady(hasSpeeds(speeds)); setGames(gaming.programs);
      setAuto(gaming.auto); setMode(gaming);
    }).catch(e => { if (!disposed) setFailed(String(e)); });
    return () => { disposed = true; };
  }, []);
  const all = mode ? suggestions([...paths, ...apps.map(app => app.exe_path)], mode) : [];
  const contains = (list: string[], path: string) => list.some(item => key(item) === key(path));
  const group = (chat: boolean) => {
    const selected = chat ? voice : games;
    const change = chat ? setVoice : setGames;
    const rows = all.filter(item => item.voice === chat);
    if (!rows.length) return <p>{chat ? "No Discord or TeamSpeak installation found." : "No games found. Use Edit → Choose games to add one manually."}</p>;
    return <div className="game-list">{rows.map(({path,label}) => {
      const existing = chat && !!mode && contains(mode.high, path);
      const checked = existing || contains(selected, path);
      return <label key={key(path)}>
        <input type="checkbox" disabled={existing || busy} checked={checked} onChange={() => {
          const next = checked ? selected.filter(item => key(item) !== key(path)) : [...selected, path];
          change(next);
          if (!chat && next.length === 0) setAuto(false);
        }} />
        <span><b>{label}</b>{existing && " · Already High"}<small>{path}</small></span>
      </label>;
    })}</div>;
  };
  const submit = async () => {
    if (!mode) return;
    const latest = (await getModes()).modes.find(m => m.id === "gaming");
    if (!latest || JSON.stringify(latest) !== JSON.stringify(mode)) throw new Error("Gaming settings changed. Reopen this window to review them.");
    const next = applyChoices(mode, games, voice, auto);
    if (JSON.stringify(next) !== JSON.stringify(mode)) {
      await saveMode(next);
      setMode(next);
    }
    if (!configureOnly) await startMode({ id:"gaming", minutes:minutes || null });
    await finish();
  };
  return <Dialog title="Set up Gaming mode" onClose={() => { if (!busy) close(); }}>
    {!mode && !failed && <p>Checking installed games and recent network activity…</p>}
    {mode && <div className="game-setup">
      <strong>Detected games</strong>
      <p>Selected games get High priority. Only choose programs you recognize.</p>
      {group(false)}
      <label><input type="checkbox" checked={auto} disabled={busy || !games.length} onChange={e => setAuto(e.target.checked)} /> Start Gaming automatically when a selected game opens</label>
      {auto && <p>Automatic sessions end when the games close. {configureOnly ? "Saving can start Gaming if a selected game is running." : "This manual start uses the duration below."}</p>}
      <strong>Voice chat</strong>
      <p>Give selected apps High priority during Gaming. They won’t start the mode.</p>
      {group(true)}
      {!ready && <p className="game-tip">Set download and upload speeds in Protection → Speed priorities to enable prioritization.</p>}
      <p>{gamingWarning}</p>
      {!configureOnly && <label>Start now for <select disabled={busy} value={minutes} onChange={e => duration(Number(e.target.value))}>
        <option value={0}>Until I stop it</option>
        {[15,30,60,120,240,480].map(n => <option value={n} key={n}>{n} minutes</option>)}
      </select></label>}
    </div>}
    {(failed || error) && <p role="alert" className="rm-error">{failed || error}</p>}
    <div className="rm-actions">
      <button className="rm-btn" type="button" disabled={busy} onClick={close}>Cancel</button>
      <button className="rm-btn rm-primary" type="button" disabled={busy || !mode} onClick={() => void run(submit, close)}>
        {configureOnly ? "Save choices" : "Start Gaming"}
      </button>
    </div>
  </Dialog>;
}
