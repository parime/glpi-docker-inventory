# Accessibility audit

[Version française](../ACCESSIBILITE.md). Scope: the screens and tabs of the plugin only, never GLPI's own
pages. Target: WCAG 2.2 levels A and AA (basis of the French RGAA 4.1), plus axe-core best practices.

This is a self-assessment, not a certification.

## Latest measure: keyboard, small screen and empty pages

GLPI 12.0.2 in French, fictitious data, 1280 and 320 px wide windows, light ("auror") and dark ("midnight")
palettes, 96 views, axe-core in Chromium.

| Check | Before | After |
| --- | --- | --- |
| Failing nodes reported by axe, light palette | 90 | 26 (GLPI) |
| Failing nodes reported by axe, dark palette | 65 | 0 |
| Views wider than a 320 px screen | 45 | 0 |
| Tooltips reachable and shown with the keyboard | no | yes |

The 26 remaining nodes in the light palette are the contrast of the header and read-only fields of GLPI forms.

On GLPI 11.0.13 (light palette, same views), the only axe findings are in the rights grid of the Profile tab,
drawn by GLPI (checkboxes without a label, empty header). The focus outline of text fields there also follows
GLPI's own, barely visible, style.

## Fixed on the plugin screens

- Wide tables scroll inside their frame; long addresses and image names wrap (WCAG 1.4.10).
- Each explanation given by a tooltip is a keyboard stop; the bubble shows on focus, follows scrolling and
  closes with Escape (2.1.1, 1.4.13).
- Scrolling tables and command blocks are reachable with the keyboard (2.1.1).
- Field help is linked to its field; a rejected field is flagged with a message under it (1.3.1, 3.3.1).
- Links in texts and tables are underlined (1.4.1).
- Each screen has its own level 1 heading; each settings tab and each new connection type has its own browser
  title (1.3.1, 2.4.2).
- Badges, buttons and text colours follow the light and dark palettes (1.4.3).
- Icons are decorative or named, table columns have a header, small targets are at least 24 px (1.1.1, 1.3.1,
  2.5.8).
- Empty pages say what to do next and offer "Add a connection" to those allowed to.

## Left to GLPI core (reported, not fixed here)

- "auror" palette: the yellow primary colour of outlined buttons.
- Item forms: header name and status (4.1:1), read-only fields (3.8:1).
- Ghost buttons of the header and drop-down lists with a barely visible focus.
- Dropdown information links without an accessible name, duplicate access keys, search pages without a level 1
  heading.

## Not verified

- Screen readers (NVDA, VoiceOver) and browsers other than Chromium.
- A tooltip repeated in a table gives a single keyboard stop: the repeats are not reachable.
- Notification emails and tickets created by the plugin.
