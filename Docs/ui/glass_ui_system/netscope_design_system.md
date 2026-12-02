---
name: "Nettle Frosted Glass"
description: "A calm, translucent frosted-glass design system for Nettle, a Windows desktop network monitor and firewall."
---

## Overview

Nettle is a calm, observational desktop network monitor and firewall for Windows (1280×800). Its interface pairs a quiet, low-contrast deep-green and charcoal atmospheric backdrop with tactile frosted-glass surfaces, crisp Inter typography, and muted per-application data colors. Nothing shouts: there are no neon glows, no harsh borders, and no monospace clutter—only clear hierarchy, generous breathing room, and legible telemetry.

## Colors

The palette anchors on a muted nettle green accent (`#5FA37A` / `#6EB38A` in dark mode, `#3F8A5E` in light mode) over deep charcoal-green dark surfaces and soft cool-slate light surfaces. Per-app chart bands and status indicators use muted, desaturated hues (soft blue-gray, dusty orange, muted purple, sage green, and cool gray) so multi-series charts stay calm and readable.

- **Primary:** Muted nettle green used for the active navigation tab, primary action buttons, active toggle switches, Protected status dot, and timeline scrubber selection.
- **Secondary / Tertiary / Chart Series:** Soft blue-gray (`#6C8799`), dusty orange (`#C0835C`), muted purple (`#9989B5`), sage green (`#6F9E84` — one band at most), and cool gray (`#8C9196`) for per-application traffic bands and breakdown bars.
- **Semantic Status:** Protected/Allow (`#5FA37A`), Warning (`#D4A359`), and Blocked/Alert (`#FFC7C2` / `#D67373`).

```yaml
colors:
  chart-slate: "#6C8799"
  chart-orange: "#C0835C"
  chart-purple: "#9989B5"
  chart-sage: "#6F9E84"
  chart-gray: "#8C9196"
  status-protected: "#5FA37A"
  status-warning: "#D4A359"
  status-blocked: "#FFC7C2"
  glass-white: "#FFFFFF"
  glass-dark: "#0F1418"
  light:
    primary: "#3F8A5E"
    on-primary: "#FFFFFF"
    primary-container: "#4E996D"
    on-primary-container: "#F4FBF7"
    secondary: "#86512F"
    on-secondary: "#FFFFFF"
    secondary-container: "#FDB78D"
    on-secondary-container: "#784625"
    tertiary: "#63557E"
    on-tertiary: "#FFFFFF"
    tertiary-container: "#7C6E98"
    on-tertiary-container: "#FFFBFF"
    error: "#BA1A1A"
    on-error: "#FFFFFF"
    error-container: "#FFDAD6"
    on-error-container: "#93000A"
    background: "#F6FAFF"
    on-background: "#171C20"
    surface: "#F6FAFF"
    surface-dim: "#D6DAE0"
    surface-bright: "#F6FAFF"
    surface-container-lowest: "#FFFFFF"
    surface-container-low: "#F0F4FA"
    surface-container: "#EAEEF4"
    surface-container-high: "#E4E8EE"
    surface-container-highest: "#DFE3E8"
    on-surface: "#171C20"
    surface-variant: "#D9E5E4"
    on-surface-variant: "#3E4948"
    outline: "#6E7979"
    outline-variant: "#BDC9C8"
    inverse-surface: "#2C3135"
    inverse-on-surface: "#EDF1F7"
    inverse-primary: "#5FA37A"
    shadow: "#000000"
    scrim: "#000000"
  dark:
    primary: "#6EB38A"
    on-primary: "#0B1F14"
    primary-container: "#5FA37A"
    on-primary-container: "#0B1F14"
    secondary: "#FDB78D"
    on-secondary: "#4F2506"
    secondary-container: "#6D3D1C"
    on-secondary-container: "#EDA980"
    tertiary: "#D0BFEE"
    on-tertiary: "#362A4F"
    tertiary-container: "#9989B5"
    on-tertiary-container: "#2C2044"
    error: "#FFB4AB"
    on-error: "#690005"
    error-container: "#93000A"
    on-error-container: "#FFDAD6"
    background: "#0F1418"
    on-background: "#DFE3E8"
    surface: "#0F1418"
    surface-dim: "#0F1418"
    surface-bright: "#353A3E"
    surface-container-lowest: "#0A0F13"
    surface-container-low: "#171C20"
    surface-container: "#1B2024"
    surface-container-high: "#262B2F"
    surface-container-highest: "#30353A"
    on-surface: "#DFE3E8"
    surface-variant: "#3E4948"
    on-surface-variant: "#BDC9C8"
    outline: "#879392"
    outline-variant: "#3E4948"
    inverse-surface: "#DFE3E8"
    inverse-on-surface: "#2C3135"
    inverse-primary: "#3F8A5E"
    shadow: "#000000"
    scrim: "#000000"
```

## Typography

**Inter** is used exclusively across all interface text, headings, labels, and numeric telemetry—no monospace fonts are used anywhere. Large bold metric numerals (`display-lg`, `headline-lg`) use `tabular-nums` for alignment, paired with quiet gray labels (`label-md`, `label-sm`).

```yaml
typography:
  display-lg:
    fontFamily: "Inter"
    fontSize: 36px
    fontWeight: 700
    lineHeight: 42px
    letterSpacing: -0.75px
  display-lg-mobile:
    fontFamily: "Inter"
    fontSize: 28px
    fontWeight: 700
    lineHeight: 34px
    letterSpacing: -0.5px
  headline-lg:
    fontFamily: "Inter"
    fontSize: 24px
    fontWeight: 600
    lineHeight: 30px
    letterSpacing: -0.4px
  headline-md:
    fontFamily: "Inter"
    fontSize: 18px
    fontWeight: 600
    lineHeight: 24px
    letterSpacing: -0.25px
  title-md:
    fontFamily: "Inter"
    fontSize: 15px
    fontWeight: 600
    lineHeight: 20px
    letterSpacing: -0.1px
  body-md:
    fontFamily: "Inter"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 20px
    letterSpacing: 0px
  body-sm:
    fontFamily: "Inter"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 18px
    letterSpacing: 0px
  label-lg:
    fontFamily: "Inter"
    fontSize: 13px
    fontWeight: 500
    lineHeight: 18px
    letterSpacing: 0px
  label-md:
    fontFamily: "Inter"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0.1px
  label-sm:
    fontFamily: "Inter"
    fontSize: 11px
    fontWeight: 500
    lineHeight: 14px
    letterSpacing: 0.2px
```

## Layout & Spacing

Designed primarily for a 1280×800 Windows desktop window. A slim top glass navigation strip (56px height) anchors the shell, with generous 24px outer padding and 16px–20px grid gutters between glass cards. Tables and lists maintain comfortable row heights with uncluttered columns.

```yaml
spacing:
  gutter-xs: 4px
  gutter-sm: 8px
  gutter-md: 16px
  gutter-lg: 20px
  gutter-xl: 24px
  section: 32px
  page-margin: 24px
```

## Elevation & Depth

Hierarchy is achieved through **Frosted Glassmorphism** layered over a soft, dark charcoal-to-deep-green gradient backdrop containing three large, low-opacity blurry ambient color blobs (deep nettle green and charcoal-green tones).
- **Glass Cards & Panels:** Translucent fill (`rgba(255, 255, 255, 0.08)` to `0.11` in dark mode; `rgba(255, 255, 255, 0.65)` in light mode), `backdrop-filter: blur(18px)`, a crisp `1px solid rgba(255, 255, 255, 0.12)` border, a subtle `inset 0 1px 0 rgba(255, 255, 255, 0.14)` top highlight, and a soft diffused drop shadow (`0 12px 32px rgba(0, 0, 0, 0.28)`).
- **Charts:** Sit inside glass cards, while the chart geometry itself remains clean, flat, and layered with smooth translucent area fills—no neon strokes or glow filters.

## Shapes

Cards, panels, and floating popups use soft 14px–16px rounded corners (`lg: 16px`), while buttons, inputs, and table pills use 10px–12px (`md: 10px`) or full pill (`full: 9999px`) for status chips and toggles.

```yaml
rounded:
  sm: 6px
  DEFAULT: 10px
  md: 12px
  lg: 16px
  xl: 20px
  full: 9999px
```

## Motion & Micro-interaction

Interactions are quiet and responsive. Hover states, tab switches, and toggle transitions settle in 150ms–200ms using `ease-out` on `opacity`, `transform`, and `background-color`. Nothing pulses or animates continuously for decoration.

```yaml
motion:
  state-change:
    duration: 150ms
    delay: 0ms
    timingFunction: ease-out
  surface-enter:
    duration: 220ms
    delay: 0ms
    timingFunction: cubic-bezier(0.2, 0, 0, 1)
```

## Voice & Content Strategy

Copy is concise, technical-friendly, and calm. Use sentence case for headings, labels, and buttons ("Lockdown mode", "Allow once", "Export CSV"). Pair every metric with clear units (`MB/s`, `GB`, `ms`). Avoid alarmist language; even firewall blocks read as matter-of-fact telemetry.

## Components

Component implementations live as individual HTML sticker sheet files in
`components/`. Each file contains the canonical, styled HTML components with
`<!-- COMPONENT: name -->` comment markers. Read each file before use.

- **Button** → `@components/button.html` — `button-primary`, `button-icon`, `button-with-icon`
- **Card** → `@components/card.html` — `card-elevated`, `card-action`, `card-interactive`, `card-interactive-2`
- **Table** → `@components/table.html` — `table-standard`, `table-interactive`, `table-selectable`
- **Tabs** → `@components/tabs.html` — `tabs-horizontal`, `tabs-with-icon`
- **Toggle** → `@components/toggle.html` — `toggle-standard`, `toggle-label`, `toggle-description`
