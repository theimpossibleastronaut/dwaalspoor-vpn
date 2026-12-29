# Themes

Choose one in the GUI under Settings. Light and dark each remember their own theme, and each theme its own accent colour. With System the GUI follows your device.

Included: Catppuccin, Rosé Pine, Gruvbox and Nord, each with a light variant and one or more dark ones. The colours come from the official palettes. Where text, a status colour or a chart line had too little contrast, only the brightness was adjusted.

## Making your own theme

A theme is a JSON file, not code. Copy one from `internal/control/ui/themes/` to the `themes` directory in your data directory and restart the node. It appears in the list by itself.

| Role | Used for |
|---|---|
| `bg`, `side` | The page; the sidebar and cards |
| `line`, `edge`, `track` | Hairlines; edges of buttons and fields; a switch that is off |
| `dim`, `ink2`, `ink` | Decoration; secondary text; text |
| `good`, `warn`, `bad` | Green, orange and red of the traffic light |
| `accents` | The choices for the accent colour. The first is the default |
| `series` | Three lines in the chart: download, upload, relayed |

**Pitfalls**

- Colours are exactly `#` and six lowercase hex digits. Anything else is refused, so a theme from a stranger can be nothing worse than ugly.
- The theme does not appear? `dwaalspoor-vpn logs --level warn` says why.
- Keep a contrast of at least 4.5 for `ink2` on `side`. Lower is allowed, but the node warns.
- Colour-blind people must be able to tell the chart lines apart too. Prefer a difference in brightness over one in hue alone.

To add a theme to the project, put it in `internal/control/ui/themes/`. The tests check the contrast.
