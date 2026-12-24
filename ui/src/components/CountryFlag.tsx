// SPDX-License-Identifier: GPL-3.0-or-later

const regionNames =
  typeof Intl !== "undefined" && typeof Intl.DisplayNames === "function"
    ? new Intl.DisplayNames(["en"], { type: "region" })
    : null;

export function countryDisplayName(code: string | null | undefined): string {
  const clean = code?.trim().toUpperCase();
  if (!clean || clean === "UNKNOWN") return "Local / Unknown";
  try {
    return regionNames?.of(clean) ?? clean;
  } catch {
    return clean;
  }
}

export function CountryFlag({
  code,
  showCode = true,
  none = "unknown",
}: {
  code: string | null | undefined;
  showCode?: boolean;
  /** The text when there is no country. */
  none?: string;
}) {
  const clean = code?.trim();
  if (!clean || clean === "unknown") {
    return showCode ? (
      <span className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
        {none}
      </span>
    ) : (
      <span
        className="inline-block w-4 text-center text-[10px] shrink-0"
        style={{ color: "var(--text-secondary)" }}
        title="Local / Unknown"
      >
        🌐
      </span>
    );
  }

  return (
    <span className="inline-flex items-center gap-1.5 shrink-0">
      <span
        className={`fi fi-${clean.toLowerCase()} rounded-[2px] shrink-0`}
        aria-hidden="true"
      />
      {showCode && <span className="text-[11px] uppercase">{clean}</span>}
    </span>
  );
}
