// SPDX-License-Identifier: GPL-3.0-or-later

export function CountryFlag({ code }: { code: string | null | undefined }) {
  const clean = code?.trim();
  if (!clean || clean === "unknown") {
    return (
      <span className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
        unknown
      </span>
    );
  }

  return (
    <span className="inline-flex items-center gap-1.5">
      <span
        className={`fi fi-${clean.toLowerCase()} rounded-[2px] shrink-0`}
        aria-hidden="true"
      />
      <span className="text-[11px] uppercase">{clean}</span>
    </span>
  );
}
