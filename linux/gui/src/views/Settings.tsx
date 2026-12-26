// SPDX-License-Identifier: GPL-3.0-or-later
import { useState, type ComponentType } from "react";
import { LockSection } from "../lock/LockSection";
import { useLock } from "../lock/useLock";
import { AboutSection } from "../manage/AboutSection";
import { AlertsSection } from "../manage/AlertsSection";
import { AppearanceSection, GeneralSection } from "../manage/DesktopSection";
import { PlanSection } from "../manage/PlanSection";
import { PrivacySection, ServiceSection, UpdatesSection } from "../manage/ServiceSection";
import { openedWith } from "../nav";

const SECTIONS: ReadonlyArray<{ id: string; label: string; Part: ComponentType }> = [
  { id: "general", label: "General", Part: GeneralSection },
  { id: "appearance", label: "Appearance", Part: AppearanceSection },
  { id: "plan", label: "Data Plan", Part: PlanSection },
  { id: "alerts", label: "Alerts & Notifications", Part: AlertsSection },
  { id: "lock", label: "Lock", Part: LockSection },
  { id: "privacy", label: "Privacy & GeoIP", Part: PrivacySection },
  { id: "service", label: "Service", Part: ServiceSection },
  { id: "updates", label: "Updates", Part: UpdatesSection },
  { id: "about", label: "About", Part: AboutSection },
];

export default function Settings() {
  const [open, setOpen] = useState<string>(() => openedWith("settings").section ?? "general");
  const { lock, error } = useLock();
  // An older service has no lock.
  const sections = SECTIONS.filter((s) => s.id !== "lock" || (lock ? lock.available : error));
  const { Part, id } = sections.find((s) => s.id === open) ?? sections[0];
  return <div className="mg st">
    <nav aria-label="Settings">
      {sections.map((s) => <button key={s.id} type="button" aria-current={s.id === id ? "true" : undefined} onClick={() => setOpen(s.id)}>{s.label}</button>)}
    </nav>
    <div className="st-body" key={id}><Part /></div>
  </div>;
}
