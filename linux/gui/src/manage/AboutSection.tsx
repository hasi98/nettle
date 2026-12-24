// SPDX-License-Identifier: GPL-3.0-or-later
import { invoke, isTauri } from "@tauri-apps/api/core";
import { openUrl } from "@tauri-apps/plugin-opener";
import { useState } from "react";
import { Modal } from "../ui";
import { CopyButton, Failure, useAction } from "./parts";

const PROJECT = "https://github.com/hasi98/nettle";

export function AboutSection() {
  const [report, setReport] = useState<string | null>(null);
  const { busy, error, run } = useAction();
  const open = (url: string) => run("open", async () => {
    if (isTauri()) await openUrl(url);
    else window.open(url, "_blank", "noopener");
  });
  const makeReport = () => run("report", async () =>
    setReport(isTauri() ? await invoke<string>("problem_report") : "Nettle problem report\n\nThis is the preview. The installed app shows versions and checks here."));
  const link = (url: string, text: string) => <a href={url} onClick={(e) => { e.preventDefault(); void open(url); }}>{text}</a>;

  return <section className="mg-section"><h2>About</h2>
    <p>Nettle shows which programs use your network, and lets you block or slow them. The traffic history stays on this computer.</p>
    <dl className="mg-facts">
      <dt>Licence</dt><dd>GPL-3.0-or-later</dd>
      <dt>Project page</dt><dd>{link(PROJECT, "github.com/hasi98/nettle")}</dd>
      <dt>Country data</dt><dd>{link("https://db-ip.com", "IP Geolocation by DB-IP")}</dd>
    </dl>
    <Failure error={error} />
    <div className="mg-actions">
      <button type="button" className="mg-button" disabled={busy === "report"} onClick={() => void makeReport()}>{busy === "report" ? "Collecting..." : "Copy problem report"}</button>
    </div>
    {report !== null && <Modal title="Problem report" onClose={() => setReport(null)}>
      <div className="mg-form">
        <p className="mg-hint">Read it before you share it. Nothing is sent by Nettle.</p>
        <textarea className="mg-report" readOnly aria-label="Problem report" value={report} />
        <div className="mg-actions">
          <CopyButton text={report}>Copy</CopyButton>
          <button type="button" className="mg-button" onClick={() => setReport(null)}>Close</button>
        </div>
      </div>
    </Modal>}
  </section>;
}
