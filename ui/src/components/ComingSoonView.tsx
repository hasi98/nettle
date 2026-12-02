// SPDX-License-Identifier: GPL-3.0-or-later

export function ComingSoonView({
  title,
  description,
}: {
  title: string;
  description: string;
}) {
  return (
    <section className="glass-card rounded-2xl p-10 flex flex-col items-center justify-center text-center gap-2 min-h-[320px]">
      <span
        className="px-3 py-1 rounded-full text-[12px] font-medium"
        style={{
          backgroundColor: "color-mix(in srgb, var(--accent) 18%, transparent)",
          color: "var(--accent-text)",
        }}
      >
        Coming soon
      </span>
      <h1 className="text-[20px] font-semibold mt-1">{title}</h1>
      <p className="text-[13px] max-w-md" style={{ color: "var(--text-secondary)" }}>
        {description}
      </p>
    </section>
  );
}
