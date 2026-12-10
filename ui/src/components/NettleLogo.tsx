// SPDX-License-Identifier: GPL-3.0-or-later

import nettleIcon from "../assets/nettle-icon.png";

export function NettleLogo({ size = 20 }: { size?: number }) {
  return (
    <img
      src={nettleIcon}
      width={size}
      height={size}
      alt=""
      aria-hidden="true"
      draggable={false}
      className="object-contain shrink-0 select-none transition-[filter] duration-200"
      style={{ filter: "var(--logo-filter)" }}
    />
  );
}
