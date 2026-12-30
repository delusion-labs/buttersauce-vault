# buttersauce-vault Desktop — Strict Design Contract

## Spatial archetype

Native Linux master-detail utility, not a web dashboard. Use full-viewport flat
panes separated by 1px hairlines: a 208px rail, a 44px context bar, a fluid
center with 36–40px rows, and a contextual 320px inspector/import drawer.
Do not park an empty import form on the canvas. Show one vault action at a time.

## Hard bans

- No blue-navy SaaS palettes, KPI tiles, hero marketing copy, uppercase
  micro-eyebrows, nested cards, or tinted circular row avatars.
- No gradients, glassmorphism, colored glow shadows, or hardcoded hex colors
  outside `ui/tokens.css`.
- Layout boxes have at most 6px corner radii; 50% is reserved for tiny status dots.
- No duplicate primary actions, external fonts, CDNs, or network fetches.
- Run `scripts/check-ui-slop.sh` for changes to the UI.

## Typography and density

Use the system UI stack (`Inter`, `Cantarell`, `system-ui`, sans-serif) and
system monospace (`JetBrains Mono`, `ui-monospace`, monospace). Use only 11px
metadata, 12px labels, 13px primary text, and 15px headings. Use tabular
numerals. Titles and controls use sentence case; uppercase is reserved for
compact 11px table headings.

## Palette and behavior

Obsidian uses neutral carbon (`#0B0B0A`, `#111110`, `#1A1A18`, `#22221F`,
`#262623`, `#ECECE7`, `#8C8C85`), monochrome inverse primary buttons, and a
restrained brass focus ring (`#D4A017`). Emerald, amber, and crimson denote
security state only. Light and High Contrast remain available. Define colors,
spacing, radii, and type sizes in `ui/tokens.css`.

Preserve all four views, clearly labeled offline Preview Mode, the existing
Tauri IPC bindings and CSP, immediate clearing of sensitive inputs, and
disabled daemon actions in Preview Mode.
