// SPDX-License-Identifier: GPL-3.0-or-later
import { useState, type ComponentType } from "react";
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
  { id: "privacy", label: "Privacy & GeoIP", Part: PrivacySection },
  { id: "service", label: "Service", Part: ServiceSection },
  { id: "updates", label: "Updates", Part: UpdatesSection },
  { id: "about", label: "About", Part: AboutSection },
];

export default function Settings() {
  const [open, setOpen] = useState<string>(() => openedWith("settings").section ?? "general");
  const { Part, id } = SECTIONS.find((s) => s.id === open) ?? SECTIONS[0];
  return <div className="mg st">
    <nav aria-label="Settings">
      {SECTIONS.map((s) => <button key={s.id} type="button" aria-current={s.id === id ? "true" : undefined} onClick={() => setOpen(s.id)}>{s.label}</button>)}
    </nav>
    <div className="st-body" key={id}><Part /></div>
  </div>;
}
