// SPDX-License-Identifier: GPL-3.0-or-later
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { WorkspaceError, WorkspaceLoading } from "./WorkspaceLoading";

describe("workspace states", () => {
  it.each([
    ["traffic", "Traffic"],
    ["protect", "Firewall"],
    ["connections", "Connections"],
    ["alerts", "Alerts"],
  ] as const)("renders a labeled loading placeholder for %s", (tab, label) => {
    const html = renderToStaticMarkup(<WorkspaceLoading tab={tab} />);
    expect(html).toContain(`Loading ${label}…`);
    expect(html).toContain('aria-busy="true"');
    expect(html).not.toContain("No alerts");
  });

  it("offers a retry for a failed load", () => {
    const html = renderToStaticMarkup(<WorkspaceError label="alerts" onRetry={() => {}} />);
    expect(html).toContain("Couldn’t load alerts");
    expect(html).toContain(">Retry</button>");
  });
});
