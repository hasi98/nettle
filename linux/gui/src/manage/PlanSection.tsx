// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from "react";
import { request, usePolled } from "../api";
import { formatBytes, formatDate } from "../format";
import type { Plan } from "../types";
import { Notice, Segments } from "../ui";
import { parseSize, planState, sizeField, WEEKDAYS, type SizeUnit } from "./logic";
import { Failure, Switch, useAction, useAnswer } from "./parts";

function Size({ label, text, unit, placeholder, onText, onUnit }: {
  label: string; text: string; unit: SizeUnit; placeholder?: string; onText: (text: string) => void; onUnit: (unit: SizeUnit) => void;
}) {
  return <div className="mg-row">
    <input className="mg-input" inputMode="decimal" aria-label={label} placeholder={placeholder} value={text} onChange={(e) => onText(e.target.value)} />
    <select className="mg-input" aria-label={`${label}, unit`} value={unit} onChange={(e) => onUnit(e.target.value as SizeUnit)}>
      <option>GB</option><option>TB</option>
    </select>
  </div>;
}

function Usage({ plan }: { plan: Plan }) {
  const state = planState(plan);
  const percent = Math.round(plan.used_pct);
  return <div className="mg-usage" data-state={state}>
    <div className="mg-usagehead"><strong>{formatBytes(plan.used_bytes)}</strong><span>of {formatBytes(plan.limit_bytes)} used</span><b>{percent}%</b></div>
    <div className="mg-bar" role="meter" aria-label="Data plan" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.min(100, percent)}
      aria-valuetext={`${percent}% used`}><i style={{ width: `${Math.min(100, plan.used_pct)}%` }} /></div>
    <dl className="mg-facts">
      <dt>{state === "over" ? "Over the limit" : "Left"}</dt><dd>{formatBytes(state === "over" ? plan.overage_bytes : plan.remaining_bytes)}</dd>
      <dt>Counted by Nettle</dt><dd>↓ {formatBytes(plan.bytes_down)}, ↑ {formatBytes(plan.bytes_up)}</dd>
      <dt>Period</dt><dd>{formatDate(plan.cycle_start)}{plan.cycle_end ? `, starts again ${formatDate(plan.cycle_end)}` : " until now"}</dd>
    </dl>
  </div>;
}

function PlanForm({ plan, onSaved, onCancel }: { plan: Plan; onSaved: (plan: Plan) => void; onCancel?: () => void }) {
  const [limit, setLimit] = useState(() => sizeField(plan.limit_bytes));
  const [cycle, setCycle] = useState(plan.cycle === "custom" ? "monthly" : plan.cycle);
  const [monthDay, setMonthDay] = useState(plan.cycle === "monthly" && plan.reset_day >= 1 ? plan.reset_day : 1);
  const [weekDay, setWeekDay] = useState(plan.cycle === "weekly" ? plan.reset_day : 1);
  const [used, setUsed] = useState<{ text: string; unit: SizeUnit }>({ text: "", unit: "GB" });
  const [lan, setLan] = useState(plan.include_lan);
  const { busy, error, setError, run } = useAction();

  const save = async () => {
    const limitBytes = parseSize(limit.text, limit.unit, 1);
    const usedBytes = parseSize(used.text, used.unit);
    if (limitBytes === null) return setError("Enter how much data the plan has.");
    if (typeof limitBytes === "string") return setError(`Limit: ${limitBytes}`);
    if (typeof usedBytes === "string") return setError(`Used so far: ${usedBytes}`);
    await run("save", async () => onSaved(await request<Plan>("plan_set", {
      limit_bytes: limitBytes, cycle, reset_day: cycle === "weekly" ? weekDay : cycle === "monthly" ? monthDay : null, used_bytes: usedBytes, include_lan: lan,
    })));
  };

  return <form className="mg-form" onSubmit={(e) => { e.preventDefault(); void save(); }}>
    <div className="mg-field"><span>Limit</span>
      <Size label="Data limit" text={limit.text} unit={limit.unit} onText={(text) => setLimit({ ...limit, text })} onUnit={(unit) => setLimit({ ...limit, unit })} />
    </div>
    <div className="mg-field"><span>Period</span>
      <Segments value={cycle} onChange={setCycle} label="Period"
        options={[{ value: "daily", label: "Day" }, { value: "weekly", label: "Week" }, { value: "monthly", label: "Month" }]} />
    </div>
    {cycle === "monthly" && <label className="mg-field"><span>Starts on day</span>
      <select className="mg-input" value={monthDay} onChange={(e) => setMonthDay(Number(e.target.value))}>
        {Array.from({ length: 31 }, (_, i) => <option key={i} value={i + 1}>{i + 1}</option>)}
      </select>
      {monthDay > 28 && <small>In shorter months it starts on the last day.</small>}
    </label>}
    {cycle === "weekly" && <label className="mg-field"><span>Starts on</span>
      <select className="mg-input" value={weekDay} onChange={(e) => setWeekDay(Number(e.target.value))}>
        {WEEKDAYS.map((day, i) => <option key={day} value={i}>{day}</option>)}
      </select>
    </label>}
    <div className="mg-field"><span>Used so far in this period</span>
      <Size label="Used so far" placeholder="Keep what Nettle counted" text={used.text} unit={used.unit} onText={(text) => setUsed({ ...used, text })} onUnit={(unit) => setUsed({ ...used, unit })} />
      <small>Enter what your provider shows, if it differs.</small>
    </div>
    <Switch on={lan} onChange={setLan}><strong>Count local traffic</strong><small>Traffic to devices on your own network. Providers do not count it.</small></Switch>
    <Failure error={error} />
    <div className="mg-actions">
      {onCancel && <button type="button" className="mg-button" onClick={onCancel}>Cancel</button>}
      <button type="submit" className="mg-button mg-primary" disabled={busy !== null}>{busy ? "Saving..." : "Save plan"}</button>
    </div>
  </form>;
}

export function PlanSection() {
  const polled = usePolled<Plan>("plan", {}, 5000);
  const [plan, setAnswer] = useAnswer(polled);
  const [editing, setEditing] = useState(false);
  const { busy, error, run } = useAction();
  const saved = (answer: Plan) => { setAnswer(answer); setEditing(false); };
  const off = () => run("off", async () => saved(await request<Plan>("plan_off")));

  return <section className="mg-section"><h2>Data plan</h2>
    <Failure error={polled.error} />
    {!plan ? !polled.error && <p className="mg-hint" role="status">Loading the data plan...</p>
      : editing ? <PlanForm plan={plan} onSaved={saved} onCancel={() => setEditing(false)} />
        : <>
          {plan.enabled ? <Usage plan={plan} />
            : <p className="mg-hint">If your connection has a data limit, Nettle can count towards it and warn you before it is used up.</p>}
          {plan.enabled && planState(plan) === "over" && <Notice kind="warning">The data plan is used up. Nettle does not stop any traffic because of this.</Notice>}
          <Failure error={error} />
          <div className="mg-actions">
            {plan.enabled && <button type="button" className="mg-button" disabled={busy !== null} onClick={() => void off()}>{busy ? "Turning off..." : "Turn off"}</button>}
            <button type="button" className="mg-button" onClick={() => setEditing(true)}>{plan.enabled ? "Change plan" : "Set up a data plan"}</button>
          </div>
        </>}
  </section>;
}
