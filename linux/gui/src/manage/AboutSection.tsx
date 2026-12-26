// SPDX-License-Identifier: GPL-3.0-or-later
import { invoke, isTauri } from "@tauri-apps/api/core";
import { openUrl } from "@tauri-apps/plugin-opener";
import { useState } from "react";
import { copyText, Failure, useAction } from "./parts";

const PROJECT = "https://github.com/hasi98/nettle";

export function AboutSection() {
  const [report, setReport] = useState<{ text: string; copied: boolean } | null>(null);
  const { busy, error, run } = useAction();
  const open = (url: string) => run("open", async () => {
    if (isTauri()) await openUrl(url);
    else window.open(url, "_blank", "noopener");
  });
  const makeReport = () => run("report", async () => {
    const text = isTauri() ? await invoke<string>("problem_report") : "Nettle problem report\n\nThis is the preview. The installed app shows versions and checks here.";
    setReport({ text, copied: await copyText(text).then(() => true, () => false) });
  });
  const link = (url: string, text: string) => <a href={url} onClick={(e) => { e.preventDefault(); void open(url); }}>{text}</a>;

  return <>
    <h2>About Nettle</h2>
    <p>Nettle Network Monitor · Licensed under GPL-3.0-or-later. {link(PROJECT, "Project page")}</p>
    <p className="mg-hint">IP Geolocation and ASN data by {link("https://db-ip.com", "DB-IP.com")} (CC BY 4.0) · Country flag icons by flag-icons (MIT).</p>
    <div className="st-box">
      <strong>Something not working?</strong>
      <small>The problem report describes your setup. Read it before you share it. Nettle sends nothing by itself.</small>
      <div className="mg-row">
        <button type="button" className="mg-button mg-primary" disabled={busy === "report"} onClick={() => void makeReport()}>{busy === "report" ? "Collecting..." : "Copy problem report"}</button>
        {link(`${PROJECT}/issues/new`, "Report a problem")}
      </div>
      <Failure error={error} />
      {report !== null && <>
        <small role="status">{report.copied ? "Copied. This is exactly what you will paste:" : "Could not copy. Select the text below and press Ctrl+C."}</small>
        <textarea className="mg-report" readOnly aria-label="Problem report" value={report.text} />
      </>}
    </div>
  </>;
}
