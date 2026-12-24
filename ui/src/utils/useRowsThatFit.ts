// SPDX-License-Identifier: GPL-3.0-or-later
import { useCallback, useState } from "react";

export function rowsThatFit(height: number, rowHeight: number, reserved: number, minimum: number): number {
  return Math.max(minimum, Math.floor((height - reserved) / rowHeight));
}

// Longer lists in a taller window. `reserved` is the space inside the box that is not rows.
export function useRowsThatFit(rowHeight: number, reserved: number, minimum: number) {
  const [rows, setRows] = useState(minimum);
  const ref = useCallback((box: HTMLElement | null) => {
    if (!box) return;
    const observer = new ResizeObserver(() =>
      setRows(rowsThatFit(box.clientHeight, rowHeight, reserved, minimum)));
    observer.observe(box);
    return () => observer.disconnect();
  }, [rowHeight, reserved, minimum]);
  return [ref, rows] as const;
}
