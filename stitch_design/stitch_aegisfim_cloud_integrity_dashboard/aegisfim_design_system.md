---
name: "AegisFIM — Enterprise Cloud Integrity System"
description: "High-contrast bento dashboard system pairing crisp white surfaces, solid black controls, mint green verification accents, and Outfit + JetBrains Mono typography."
---

## Overview

AegisFIM uses a high-contrast, clinical minimalism tailored for enterprise cloud security and file integrity operations. Pure white bento cards sit over a soft light neutral gray canvas with crisp hairline borders and zero drop-shadow clutter, allowing cryptographic statuses, verification metrics, and tamper alerts to read at a glance.

- **Brand Personality:** Precise, verifiable, authoritative, and calm under incident pressure.
- **Target Audience:** SecOps engineers, cloud infrastructure leads, and compliance auditors monitoring S3/object storage baselines.
- **Design Style:** Modern Swiss Bento — flat elevation with 1px hairline borders, 20px card radii, solid `#000000` primary actions, `#76FB91` mint green verification highlights, and `#EF4444` crimson reserved strictly for tampered alerts.

## Colors

The palette is strictly light-mode and high-contrast. Pure black anchors interactive controls and active navigation pills; vibrant mint green signals verified integrity and continuous watcher health; muted crimson appears exclusively on tampered file alerts.

```yaml
colors:
  canvas: "#F3F4F6"
  canvas-alt: "#EDEDED"
  surface: "#FFFFFF"
  on-surface: "#000000"
  on-surface-muted: "#5C6370"
  surface-subtle: "#F9FAFB"
  primary: "#000000"
  on-primary: "#FFFFFF"
  mint: "#76FB91"
  on-mint: "#002109"
  mint-soft: "#C6FFC8"
  border: "#E5E7EB"
  border-strong: "#D1D5DB"
  tamper-red: "#EF4444"
  tamper-tint: "#FEF2F2"
  on-tamper-tint: "#991B1B"
  drift-amber: "#F59E0B"
  drift-tint: "#FFFBEB"
  on-drift-tint: "#92400E"
  verified-dot: "#10B981"
  verified-tint: "#ECFDF5"
  on-verified-tint: "#065F46"
  missing-gray: "#9CA3AF"
  missing-tint: "#F3F4F6"
  on-missing-tint: "#374151"
```

## Typography

**Outfit** provides geometric clarity for display metrics, section titles, and interface controls. **JetBrains Mono** renders all cryptographic digests, S3 bucket URIs, object paths, version tags, and audit timestamps with tabular precision.

```yaml
typography:
  display-lg:
    fontFamily: "Outfit"
    fontSize: 40px
    fontWeight: 600
    lineHeight: 44px
    letterSpacing: -0.02em
  display-lg-mobile:
    fontFamily: "Outfit"
    fontSize: 32px
    fontWeight: 600
    lineHeight: 36px
    letterSpacing: -0.02em
  headline-lg:
    fontFamily: "Outfit"
    fontSize: 32px
    fontWeight: 600
    lineHeight: 38px
    letterSpacing: -0.02em
  headline-md:
    fontFamily: "Outfit"
    fontSize: 18px
    fontWeight: 600
    lineHeight: 24px
    letterSpacing: -0.01em
  title-md:
    fontFamily: "Outfit"
    fontSize: 15px
    fontWeight: 600
    lineHeight: 20px
  body-md:
    fontFamily: "Outfit"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 20px
  body-sm:
    fontFamily: "Outfit"
    fontSize: 12px
    fontWeight: 400
    lineHeight: 16px
  label-lg:
    fontFamily: "Outfit"
    fontSize: 13px
    fontWeight: 500
    lineHeight: 18px
  label-sm:
    fontFamily: "Outfit"
    fontSize: 11px
    fontWeight: 600
    lineHeight: 14px
    letterSpacing: 0.06em
  mono-md:
    fontFamily: "JetBrains Mono"
    fontSize: 13px
    fontWeight: 500
    lineHeight: 18px
  mono-sm:
    fontFamily: "JetBrains Mono"
    fontSize: 12px
    fontWeight: 400
    lineHeight: 16px
```

## Layout & Spacing

A desktop-first 12-column bento grid inside a max-width 1440px container with 24px page padding and 16px card gutters. The main workspace splits asymmetrically (8 columns / ~68% for the Monitored Cloud Objects table, 4 columns / ~32% for the Tamper-Evident Audit Trail).

```yaml
spacing:
  xs: 4px
  sm: 8px
  md: 12px
  lg: 16px
  xl: 20px
  2xl: 24px
  3xl: 32px
```

## Elevation & Depth

Flat structural hierarchy with zero drop shadows. Depth is established solely through contrast between the `#F3F4F6` canvas and `#FFFFFF` bento cards, bounded by 1px `#E5E7EB` hairline borders. Interactive controls use solid `#000000` fills or `#D1D5DB` 1px borders.

## Shapes

Bento cards use a signature `20px` corner radius (`rounded-card`). Navigation pills, action buttons, search inputs, and status badges use full pill radii (`9999px`). Table filter tabs and inner code chips use `10px` (`rounded-md`).

```yaml
rounded:
  sm: 6px
  md: 10px
  lg: 14px
  card: 20px
  full: 9999px
```

## Motion & Micro-interaction

Fast, deterministic state transitions for security operations. Hover and filter tab switches complete within 120ms with no layout-shifting animations or decorative loops.

```yaml
motion:
  state-change:
    duration: 120ms
    delay: 0ms
    timingFunction: ease-out
  surface-enter:
    duration: 200ms
    delay: 0ms
    timingFunction: cubic-bezier(0.2, 0, 0, 1)
```

## Voice & Content Strategy

- **Tone of voice:** Crisp, technical, factual. Every label states exact verification counts, cryptographic algorithms, or object paths without marketing fluff.
- **Capitalisation:** Sentence case for event descriptions and table actions; title case for card headers and navigation tabs; uppercase with wide tracking for page kickers.
- **Numbers & formats:** Tabular numerals (`tabular-nums`) for all percentages, object counts, durations, and timestamps. Comma decimal formatting (`99,7%`, `99,6%`) matching the reference telemetry style.

## Components

Component implementations live as individual HTML sticker sheet files in
`components/`. Each file contains the canonical, styled HTML components with
`<!-- COMPONENT: name -->` comment markers. Read each file before use.

- **Badge** → `@components/badge.html` — `badge-numeric`, `badge-dot`
- **Button** → `@components/button.html` — `button-primary`, `button-icon`, `button-with-icon`
- **Card** → `@components/card.html` — `card-elevated`, `card-action`, `card-interactive`, `card-interactive-2`
- **Table** → `@components/table.html` — `table-standard`, `table-interactive`, `table-selectable`
