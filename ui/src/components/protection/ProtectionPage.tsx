// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useMemo } from "react";
import { localProtection } from "../../remoteApi";
import { getModes, getPriorities } from "../../modesApi";
import type { AppSummary } from "../../types";
import { isUnidentifiedPath } from "../../utils/firewall";
import { useWindowVisibility } from "../../utils/useWindowVisibility";
import { AppIcon } from "../AppIcon";
import type { PartId } from "./logic";
import { ProtectionView } from "./ProtectionView";
import { usePart, useProtection } from "./useProtection";

export function ProtectionPage({ apps, show, notifications, onWaiting }: {
  apps: AppSummary[]; show: { part: PartId | null }; notifications: boolean; onWaiting: (programs: number) => void;
}) {
  const visible = useWindowVisibility();
  const modes = usePart("this pc modes", getModes, visible);
  useEffect(() => {
    window.addEventListener("nettle:mode-action", modes.reload);
    return () => window.removeEventListener("nettle:mode-action", modes.reload);
  }, [modes.reload]);
  const priorities = usePart("this pc priorities", getPriorities, visible);
  const protection = useProtection("this pc", localProtection, { ask: visible, all: visible });
  const ask = protection.ask.data;
  useEffect(() => { if (ask) onWaiting(ask.on ? ask.waiting.length : 0); }, [ask, onWaiting]);
  const known = useMemo(() => apps.filter(a => !isUnidentifiedPath(a.exe_path)).map(a => ({ path: a.exe_path, name: a.name })), [apps]);
  return (
    <div className="flex-1 min-h-0 overflow-y-auto">
      <ProtectionView protection={protection} local={{ modes, priorities }} show={show} place={{
        api: localProtection, computer: null, os: "windows", canChange: true, apps: known, quiet: !notifications,
        icon: (name, path) => <AppIcon exePath={path} name={name} size={22} />,
      }} />
    </div>
  );
}
