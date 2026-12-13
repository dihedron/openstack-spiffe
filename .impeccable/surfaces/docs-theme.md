---
version: 1
slug: "docs-theme"
primary_target: "docs/common/theme"
related_targets: []
---

# Surface: the openstack-spiffe manuals (aldvs PDF theme)

Mode: Read. Readers: cloud operators on screen, jumping to a procedure, key, error or metric. Source: the AsciiDoc manuals under `docs/` (Setup Guide, Operator's Guide, Architecture and Design Guide), typeset by aldvs to A4, landscape pages for wide tables and diagrams. Constraints: aldvs theme keys only (page, text, headings, tables, code, admonitions, header and footer zones with a rule image, title page); fonts embeddable (SIL OFL); the theme lives in this repo until aldvs fetches remote themes.

## Direction contract

THESIS: Each manual is one sheet of a survey series; the map collar orients, the column reads. Refuses the vendor-manual default of a blue title bar, shaded table headers and grey code boxes.

OWN-WORLD: White paper, ink #1d1d1b. Contour brown #9c5a2c carries the collar: head and foot neatlines with grid ticks, the logo roundel centred on the head rule, chapter numbers, code rules. Water blue #2f6fa7 for notes, forest green #4f7d2c for tips, survey red #c8102e for warnings and the one value that matters. Barlow Semi Condensed in two weights for heads, labels, table headers and collar; Source Serif 4 for the column; Source Code Pro for code. Tables ruled ink above and below the header, hairline rows, no fills.

STORY: The reader opens a manual, sees which sheet and chapter they are on in the collar, scans ruled tables and labelled callouts for the key, error or step, and copies exact values from plain listings.

FIRST VIEWPORT: An A4 chapter page: collar line with series name left and "Sheet n of 3 · manual" right, a ticked neatline with the logo roundel centred; chapter number large in contour brown beside the title over a brown rule; serif column justified at about 75 characters; legend-style callouts with uppercase labels; ruled reference table; listing on a faint tint with a brown left rule; foot neatline with section title and page number.

FORM: Survey map sheet series, candidate 6 of 7. seed:4249e52e8dffbb53

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
