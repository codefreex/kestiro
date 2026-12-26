# Kestiro brand pack (v2.0)

The **K-bird** is a bold K. The dark notch under the upper stem is an eagle's head facing right, with a hooked beak and a white eye. A purple wing sweeps along the lower stem in one arc. The word "estiro" follows the K, so the K-bird is the first letter of the logo.

v2.0 redraws the founder's traced logo with clean vectors: straight edges are true lines, the neck is one quarter-ellipse, the wing is one crescent (two curves), and every file uses the same geometry. It replaces the v1.3 blue K-bird.

Preview, old next to new at every size: `logo/preview.html`.

## Colors

| Name | Hex | Use |
| --- | --- | --- |
| Kestiro Purple | `#7146FF` | The wing, in every version (light and dark) |
| Ink | `#0E121B` | K-bird and "estiro" on light backgrounds |
| White | `#FFFFFF` | K-bird and "estiro" on dark backgrounds, mark on the icon plate |
| Plate | `#111419` | App icon and favicon plate, with a `#252B36` hairline ring |
| Midnight | `#0B0E15` | Dark canvas behind the flattened dark logo, PWA background |

Why the wing is `#7146FF` on light backgrounds too: the wing touches the ink K, so it has to stand apart from ink as well as from the page. `#7146FF` is 3.6:1 against ink and 5.2:1 against white. The darker `#4E26C4` from the first draft is 8.8:1 against white but only 2.1:1 against ink, so at small sizes it merges into the K. On dark backgrounds `#7146FF` is 5.2:1 against the white K and 3.7:1 against Midnight. All pass the 3:1 minimum for graphics (WCAG 1.4.11).

## Files

### `/logo`
| File | Use |
| --- | --- |
| `kestiro-logo-light.svg` · `.png` | Full logo for light backgrounds (ink, transparent) |
| `kestiro-logo-dark.svg` · `.png` | Full logo for dark backgrounds (white, transparent) |
| `kestiro-logo-on-white.png` · `kestiro-logo-on-dark.png` | Flattened, for docs and slides |
| `kestiro-mark.svg` · `kestiro-mark-1024.png` | The K-bird alone, light backgrounds (transparent) |
| `kestiro-mark-on-dark.svg` · `kestiro-mark-on-dark-1024.png` | The K-bird alone, dark backgrounds |
| `kestiro-mark-mono.svg` | One color (`currentColor`): stamps, embossing, single-ink print. The wing merges into the K |
| `kestiro-icon.svg` · `kestiro-icon-1024.png` | App icon and avatar: the K-bird on the plate |

The letters are outlined vectors, so no font is needed to show the logo.

### `/favicon`
`favicon.svg`, `favicon.ico` (16/32/48/64), `favicon-16…512.png`, `apple-touch-icon.png` (180, full-bleed), `site.webmanifest`, `head-snippet.html`. Put the files at the site root and paste the snippet into `<head>`. The 16, 32 and 48–64 px files draw the K-bird larger and drop the hairline ring so it stays readable.

### `/app-icons`
`icon-192.png`, `icon-512.png` (rounded plate), `maskable-192.png`, `maskable-512.png` (full-bleed, K-bird inside the safe zone), `app-icon-1024.png` (store icon).

### `/social`
`og-card-1200x630.png`: Open Graph and X card. It still shows the v1.3 logo and blue blocks and needs a redesign.

## Rules
- Clear space: 8 units of the logo's 124-unit height on every side (the SVG viewBoxes include it).
- Minimum size: icon 16 px; full logo 96 px wide on screen, 20 mm in print.
- Keep the wing purple in color versions; use the mono mark when only one ink is available.
- Never add gradients or outlines, rotate it, recolor the wing, place it on a photo without a solid plate, or set "Kestiro" in another typeface next to it.
