// SPDX-License-Identifier: GPL-3.0-or-later
import { useCallback, useState } from "react";

/** Longer lists in a taller window. `reserved` is the space inside the box that is not rows. */
export function useRowsThatFit(rowHeight: number, reserved: number, minimum: number) {
  const [rows, setRows] = useState(minimum);
  const ref = useCallback((box: HTMLElement | null) => {
    if (!box) return;
    const observer = new ResizeObserver(() => setRows(Math.max(minimum, Math.floor((box.clientHeight - reserved) / rowHeight))));
    observer.observe(box);
    return () => observer.disconnect();
  }, [rowHeight, reserved, minimum]);
  return [ref, rows] as const;
}
