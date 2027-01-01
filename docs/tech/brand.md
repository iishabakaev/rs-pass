# Brand assets

One mark for every app: a white shield with a keyhole cut out (right half tinted for depth) on an orange gradient (`#FF8A3D` → `#E2550C`). Hand-written SVG masters in `assets/brand/`; every raster icon in the repo is generated from them, never edited by hand.

| Master | Used for |
|---|---|
| `icon.svg` | Desktop app (`apps/desktop/src-tauri/icons/`: `.icns`, `.ico`, Linux PNGs, Windows Store logos); Safari containing app (`native/safari-extension/App/AppIcon.icns`). Rounded square on the macOS grid (824 px of 1024, soft shadow). |
| `tile.svg` | Browser extension icons (`extension/public/icon/`, WXT puts them in the manifest), UI favicon (`ui/public/favicon.svg`), README logo, website icons and social card. Same rounded square without padding or shadow, legible at 16 px. |
| `icon-ios.svg` | iOS app icon (`gen/apple/Assets.xcassets/AppIcon.appiconset`): full-bleed, opaque; the system applies the mask. |
| `android-background.svg`, `android-foreground.svg` | Android adaptive icon layers and the themed (monochrome) icon; the mark stays inside the 66 dp safe circle. Wired by `mobile.json` (Tauri icon manifest, also holds `icon-ios.svg`). |
| `glyph.svg` | Monochrome mark: macOS menu bar (`icons/tray.png`, template image the system tints; Windows/Linux trays use the app icon) and Safari toolbar (`extension/public/toolbar/`, set as `action.default_icon` for Safari only, which tints grayscale icons; Chrome and Firefox show the colour icon). |

The shield and keyhole path is the same in every master; change it in all of them.

## In the app

The UI is neutral (shadcn tokens in `ui/src/index.css`); the brand colour marks identity and state, never carries text on a fill. Buttons stay `--primary` (neutral): white on `#E2550C` is 3.8:1, below the 4.5:1 AA floor for labels.

| Token | Light | Dark | Use |
|---|---|---|---|
| `--brand` | `oklch(0.63 0.19 41)` = `#E2550C` | `oklch(0.75 0.167 50.5)` = `#FF8A3D` | Active rail icon, active tab icon and indicator, TOTP ring, focus ring (`--ring`, `--sidebar-ring`), top of the mark |
| `--brand-strong` | `oklch(0.553 0.174 38.4)` = `#C2410C` | `oklch(0.63 0.19 41)` = `#E2550C` | Bottom of the mark |
| `--success` | `oklch(0.6 0.15 150)` = `#25984D` | `oklch(0.75 0.16 150)` = `#55C975` | Done and passed ticks (`text-success`), strongest password |
| `--warning` | `oklch(0.64 0.14 70)` = `#C17A00` | `oklch(0.78 0.16 75)` = `#F2A618` | Favourite star (`--color-favorite`: `fill-favorite text-favorite`) |
| `--strength-3` | `oklch(0.62 0.15 125)` = `#729513` | `oklch(0.8 0.17 125)` = `#A5D046` | Fourth strength step |

Strength meter steps (`bg-strength-0…4`): `--destructive`, `--brand`, `--warning`, `--strength-3`, `--success`. Raw Tailwind palette classes (`emerald-600`, `amber-500`) are not used: they have no dark variant and do not follow the theme.

Contrast (WCAG 2) on every surface: every token clears 3:1 for icons and indicators. None is a text colour: `--brand-strong` would pass 4.5:1 everywhere except dark `--accent` / `--muted`; the light semantic tokens stay near 3.5:1 because darker greens and ambers turn brown.

| Surface | `--brand` light | `--brand` dark | `--brand-strong` light | `--brand-strong` dark |
|---|---|---|---|---|
| `--background` | 3.8 | 8.4 | 5.2 | 5.2 |
| `--card`, `--popover` | 3.8 | 7.6 | 5.2 | 4.7 |
| `--sidebar` | 3.6 | 7.6 | 5.0 | 4.7 |
| `--accent`, `--muted` | 3.5 | 6.4 | 4.8 | 4.0 |

| Surface | `--success` light | `--success` dark | `--warning` light | `--warning` dark | `--strength-3` light | `--strength-3` dark |
|---|---|---|---|---|---|---|
| `--background` | 3.7 | 9.5 | 3.5 | 9.7 | 3.5 | 11.0 |
| `--card`, `--popover` | 3.7 | 8.6 | 3.5 | 8.7 | 3.5 | 10.0 |
| `--sidebar` | 3.5 | 8.6 | 3.3 | 8.7 | 3.4 | 10.0 |
| `--accent`, `--muted` | 3.4 | 7.2 | 3.2 | 7.4 | 3.2 | 8.4 |

The focus ring drawn at 50 % (`ring-ring/50`, `outline-ring/50`) reaches 1.9:1 (light) and 2.8:1 (dark), up from 1.5 and 1.9 with the former grey.

`BrandMark` (`ui/src/components/BrandMark.tsx`) inlines the `glyph.svg` path with a `--brand` → `--brand-strong` gradient: 40 px above the title of every first-run and unlock card (create, join, Emergency Kit, biometric offer, password and biometric unlock), 24 px beside the Quick Access search, 20 px at the leading edge of the iOS navigation bar on tab screens. Labelled `rs-pass` on the cards, decorative elsewhere.

## Regenerate

```
mise run brand:icons
```

This renders app and extension icons with `cargo tauri icon` (Tauri CLI from `mise.toml`, resvg inside) and optimises with `oxipng`, which also drops the alpha channel of the opaque iOS icons (App Store Connect rejects it).

`apps/desktop/src-tauri/gen/apple` and `gen/android` hold their own copies of the mobile icons. `cargo tauri ios init` / `android init` reset them to Tauri's defaults: run `mise run brand:icons` afterwards.

For the [website](github-pages.md), run `mise run site:assets` after changing
[`tile.svg`](../../assets/brand/tile.svg) or the [card layout](../../apps/site/graphics.html).
It copies the master to `apps/site/public/tile.svg` and renders `icon.png` (180×180)
and `social.png` (1200×630) there with the UI E2E Playwright Chromium installation.
Use the same Chromium build and system fonts (Arial for the wordmark) for byte comparisons.
To repeat the render with a specific local Chromium, run
`mise run -f site:assets /path/to/chromium`. Check the generated files with
`mise run site:check` before including them in the static site.
