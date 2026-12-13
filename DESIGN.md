---
name: openstack-spiffe manuals
description: The PDF look of the Setup Guide, the Operator's Guide and the Architecture and Design Guide, an aldvs theme pack in docs/common/theme/.
colors:
  ink: "#1d1d1b"
  contour: "#9c5a2c"
  water: "#2f6fa7"
  forest: "#4f7d2c"
  survey-red: "#c8102e"
  hairline: "#c9c4bc"
  tint: "#f6f3ee"
  quiet: "#5e5a54"
typography:
  heading: { family: "Barlow Semi Condensed", weights: [500, 600] }
  body: { family: "Source Serif 4", size: 10.5pt, leading: 15pt }
  code: { family: "Source Code Pro", size: 8.5pt, leading: 11.5pt }
rounded: 0pt
---

# The openstack-spiffe manuals

## North star

Each manual is one sheet of a survey map series. The collar (running head and foot) tells the reader where they are; the column is for reading. Readers are cloud operators on screen, jumping to a procedure, a configuration key, an error or a metric, and copying exact values out of listings.

The look refuses the vendor-manual default: no blue title bar, no shaded table headers, no grey boxes round code.

## The collar

- **Head:** `OPENSTACK-SPIFFE` at the left, the logo roundel at the centre, the current chapter at the right, over a contour-brown neatline with ticks every 5 mm, longer every 25 mm, longest at the centre under the logo.
- **Foot:** the same neatline mirrored, ticks pointing up, then the document's title at the left and the page number at the right.
- The collar text is Barlow Semi Condensed, 8 pt, in `quiet`. The document title is in the foot, not the head, because the full titles are long enough to wrap in a head zone.

## Colour

| Name | Value | Use |
|---|---|---|
| ink | `#1d1d1b` | the text |
| contour | `#9c5a2c` | headings, table header labels, neatlines, quote bars, cautions |
| water | `#2f6fa7` | notes, links |
| forest | `#4f7d2c` | tips |
| survey-red | `#c8102e` | warnings, important notes, and the `key` role: the one value on a page that matters |
| hairline | `#c9c4bc` | table rules and block edges |
| tint | `#f6f3ee` | the paper under a listing |
| quiet | `#5e5a54` | captions, the collar text |

Colour marks meaning, never decoration. Survey red is rare by rule: use `[.key]#value#` at most once or twice in a section.

## Type

- **Barlow Semi Condensed** (Medium, SemiBold): headings, table text, captions, the collar. Condensed so tables of keys and values fit the column.
- **Source Serif 4**: the column, justified and hyphenated, 10.5/15 pt, about 75 characters a line.
- **Source Code Pro**: listings and inline code.

All three are SIL OFL 1.1 and embedded; the licences and `SHA256SUMS` are in `docs/common/theme/fonts/`.

## Blocks

- **Callouts** (admonitions) are legend entries: a 0.6 pt frame all round in the colour of the kind, no fill, the label in capitals. Never a bar on one side.
- **Listings** sit on the `tint` paper with no rule and no frame.
- **Tables** are ruled with hairlines, with no fills and no stripes; the header row is set in contour brown.
- **Quotes** carry a thin contour bar.

## Limits

- Header and foot zones take only `{page-number}`, `{page-count}`, `{doctitle}`, `{author}` and `{section-title}`, so a "sheet n of 3" label is not possible.
- Heading colour applies to every level; chapter numbers cannot be set apart from their titles.
- The neatlines are SVG pictures 166 mm wide. aldvs scales a rule picture by its height, so on a landscape page they stop short of the text width.
- The admonition label uses the body face; aldvs has no key for the label's font.

## Building

`docs/build.sh` (or `make docs`) packs `docs/common/theme/` into `build/theme/openstack-spiffe-VERSION.zip` and sets each manual with `--theme openstack-spiffe`. Check the pack with `aldvs theme check docs/common/theme`. The pack will move to a separate themes repository once aldvs can fetch remote themes.
