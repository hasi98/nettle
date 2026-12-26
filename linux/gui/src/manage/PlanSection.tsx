// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from "react";
import { request, usePolled } from "../api";
import { formatBytes, formatDate } from "../format";
import type { Plan } from "../types";
import { Notice } from "../ui";
import { parseSize, planState, sizeField, WEEKDAYS, type SizeUnit } from "./logic";
import { Check, Failure, useAction, useAnswer } from "./parts";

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
    <div className="mg-between"><strong>{formatBytes(plan.used_bytes)} / {formatBytes(plan.limit_bytes)}</strong>
      <b>{plan.overage_bytes > 0 ? `Over by ${formatBytes(plan.overage_bytes)}` : `${formatBytes(plan.remaining_bytes)} left (${percent}% used)`}</b></div>
    <div className="mg-bar" role="meter" aria-label="Data plan" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.min(100, percent)}
      aria-valuetext={`${percent}% used`}><i style={{ width: `${Math.min(100, plan.used_pct)}%` }} /></div>
    <small>Since {formatDate(plan.cycle_start)}{plan.cycle_end ? ` · Resets ${formatDate(plan.cycle_end)}` : ""} · Counted here ↓ {formatBytes(plan.bytes_down)}, ↑ {formatBytes(plan.bytes_up)}</small>
  </div>;
}

function PlanForm({ plan, onSaved, onCancel }: { plan: Plan; onSaved: (plan: Plan) => void; onCancel: () => void }) {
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
    <div className="st-grid">
      <div className="mg-field"><span>Data limit</span>
        <Size label="Data limit" text={limit.text} unit={limit.unit} onText={(text) => setLimit({ ...limit, text })} onUnit={(unit) => setLimit({ ...limit, unit })} />
      </div>
      <label className="mg-field"><span>Billing cycle</span>
        <select className="mg-input" value={cycle} onChange={(e) => setCycle(e.target.value as typeof cycle)}>
          <option value="monthly">Monthly</option><option value="weekly">Weekly</option><option value="daily">Daily</option>
        </select>
      </label>
      {cycle === "monthly" && <label className="mg-field"><span>Reset day of month (1-31)</span>
        <select className="mg-input" value={monthDay} onChange={(e) => setMonthDay(Number(e.target.value))}>
          {Array.from({ length: 31 }, (_, i) => <option key={i} value={i + 1}>{i + 1}</option>)}
        </select>
        {monthDay > 28 && <small>In shorter months it resets on the last day.</small>}
      </label>}
      {cycle === "weekly" && <label className="mg-field"><span>Reset day of week</span>
        <select className="mg-input" value={weekDay} onChange={(e) => setWeekDay(Number(e.target.value))}>
          {WEEKDAYS.map((day, i) => <option key={day} value={i}>{day}</option>)}
        </select>
      </label>}
      <div className="mg-field"><span>Already used in this cycle</span>
        <Size label="Already used" placeholder="As counted" text={used.text} unit={used.unit} onText={(text) => setUsed({ ...used, text })} onUnit={(unit) => setUsed({ ...used, unit })} />
        <small>Only if your provider shows another number.</small>
      </div>
    </div>
    <Check on={!lan} onChange={(on) => setLan(!on)} title="Exclude local network (LAN) traffic"
      text="Transfers to devices on your own network do not count towards the data limit. Traffic still shows them." />
    <Failure error={error} />
    <div className="mg-actions mg-left">
      <button type="submit" className="mg-button mg-primary" disabled={busy !== null}>{busy ? "Saving..." : "Save plan"}</button>
      {!plan.enabled && <button type="button" className="mg-button" onClick={onCancel}>Cancel</button>}
    </div>
  </form>;
}

export function PlanSection() {
  const polled = usePolled<Plan>("plan", {}, 5000);
  const [plan, setAnswer] = useAnswer(polled);
  const [starting, setStarting] = useState(false);
  const { busy, error, run } = useAction();
  const saved = (answer: Plan) => { setAnswer(answer); setStarting(false); };
  const turn = (on: boolean) => {
    if (on) setStarting(true);
    else if (plan?.enabled) void run("off", async () => saved(await request<Plan>("plan_off")));
    else setStarting(false);
  };

  return <>
    <h2>Data Plan &amp; ISP Limit</h2>
    <Failure error={polled.error} />
    {!plan ? !polled.error && <p className="mg-hint" role="status">Loading data plan settings...</p> : <>
      <Check on={plan.enabled || starting} disabled={busy !== null} onChange={turn} title="Enable data plan tracking"
        text="Tracks total download + upload in your billing cycle and notifies you as you approach the limit." />
      <Failure error={error} />
      {plan.enabled && <Usage plan={plan} />}
      {plan.enabled && planState(plan) === "over" && <Notice kind="warning">The data plan is used up. Nettle does not stop any traffic because of this.</Notice>}
      {(plan.enabled || starting) && <PlanForm key={`${plan.enabled} ${plan.limit_bytes} ${plan.cycle} ${plan.reset_day} ${plan.include_lan}`} plan={plan} onSaved={saved} onCancel={() => setStarting(false)} />}
    </>}
  </>;
}
