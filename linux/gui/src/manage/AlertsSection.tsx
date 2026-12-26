// SPDX-License-Identifier: GPL-3.0-or-later
import { request, usePolled } from "../api";
import { nameHints } from "../names";
import type { AlertKind, Alerts } from "../types";
import { ALERT_KINDS } from "./alertKinds";
import { useDesktop } from "./DesktopSection";
import { AppCell } from "./FirewallTables";
import { Check, Failure, useAction, useAnswer } from "./parts";

export function AlertsSection() {
  const desktop = useDesktop();
  const polled = usePolled<Alerts>("alerts", { after: null, unread: false, limit: 1 }, 5000);
  const [data, setAnswer] = useAnswer(polled);
  const { busy, error, run } = useAction();
  const turn = (kind: AlertKind, on: boolean) => run(`kind ${kind}`, async () => {
    await request("alerts_kind", { kind, on });
    if (data) setAnswer({ ...data, kinds: { ...data.kinds, [kind]: on } });
  });
  const unmute = (path: string) => run(`unmute ${path}`, async () => {
    await request("alerts_mute", { app: path, muted: false });
    if (data) setAnswer({ ...data, muted: data.muted.filter((m) => m.exe_path !== path) });
  });
  const hints = nameHints(data?.muted ?? []);

  return <>
    <h2>Alerts &amp; Notifications</h2>
    {desktop.settings && <div className="st-box"><Check on={desktop.settings.notifications} disabled={desktop.busy} onChange={(notifications) => desktop.set({ notifications })}
      title="Desktop popup notifications" text="Show alerts that matter as notifications of your desktop, while this app runs." /></div>}
    <Failure error={desktop.error} />
    <Failure error={polled.error} />
    {!data ? !polled.error && <p className="mg-hint" role="status">Loading alert settings...</p> : <>
      <div className="st-list" role="group" aria-label="Kinds of alerts">
        {ALERT_KINDS.map((k) => <Check key={k.kind} on={data.kinds[k.kind]} disabled={busy !== null} onChange={(on) => void turn(k.kind, on)} title={k.setting} />)}
      </div>
      <h3>Muted apps</h3>
      {data.muted.length === 0 && <p className="mg-hint">No muted apps. Open an alert and choose Mute app alerts to get no more alerts about that app.</p>}
      {data.muted.length > 0 && <div className="st-list">{data.muted.map((app) => <div key={app.exe_path} className="mg-between">
        <AppCell name={app.name} path={app.exe_path} hint={hints.get(app.exe_path)} />
        <button type="button" className="mg-button mg-small" aria-label={`Unmute ${app.name}`} disabled={busy !== null} onClick={() => void unmute(app.exe_path)}>Unmute</button>
      </div>)}</div>}
      <Failure error={error} />
    </>}
  </>;
}
