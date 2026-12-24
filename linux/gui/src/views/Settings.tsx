// SPDX-License-Identifier: GPL-3.0-or-later
import { AboutSection } from "../manage/AboutSection";
import { DesktopSection } from "../manage/DesktopSection";
import { PlanSection } from "../manage/PlanSection";
import { ServiceSection } from "../manage/ServiceSection";

export default function Settings() {
  return <div className="mg">
    <div className="mg-scroll mg-settings">
      <div><DesktopSection /><PlanSection /></div>
      <div><ServiceSection /><AboutSection /></div>
    </div>
  </div>;
}
