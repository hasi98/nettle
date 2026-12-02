// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { appColor } from "../utils/format";

const iconCache = new Map<string, string | null>();

export function AppIcon({
  exePath,
  name,
  size = 36,
}: {
  exePath: string;
  name: string;
  size?: number;
}) {
  const [src, setSrc] = useState<string | null>(() => iconCache.get(exePath) ?? null);

  useEffect(() => {
    if (iconCache.has(exePath)) {
      setSrc(iconCache.get(exePath) ?? null);
      return;
    }

    let cancelled = false;
    invoke<string | null>("get_app_icon", { exePath })
      .then((res) => {
        iconCache.set(exePath, res);
        if (!cancelled) setSrc(res);
      })
      .catch(() => {
        iconCache.set(exePath, null);
      });

    return () => {
      cancelled = true;
    };
  }, [exePath]);

  const bg = appColor(exePath);
  const letter = (name.trim()[0] || "?").toUpperCase();

  if (src) {
    return (
      <img
        src={src}
        alt=""
        width={size}
        height={size}
        className="rounded-md object-contain shrink-0"
        style={{ width: size, height: size }}
      />
    );
  }

  return (
    <div
      className="rounded-md flex items-center justify-center font-semibold shrink-0 select-none"
      style={{
        width: size,
        height: size,
        backgroundColor: `${bg}33`,
        border: `1px solid ${bg}55`,
        color: bg,
        fontSize: Math.max(12, Math.round(size * 0.44)),
      }}
      aria-hidden="true"
    >
      {letter}
    </div>
  );
}
