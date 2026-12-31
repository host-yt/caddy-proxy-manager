package view

import "html/template"

// iconPaths holds the shapes for the "icon" template func: 24x24 grid, stroked
// with currentColor.
var iconPaths = map[string]string{
	"grid":          `<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>`,
	"globe":         `<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.7-3.8-9s1.3-6.4 3.8-9z"/>`,
	"users":         `<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.4-3.6 3-5.5 6.5-5.5s6.1 1.9 6.5 5.5M15.5 4.8a3.5 3.5 0 0 1 0 6.4M18 14.9c2 .7 3.2 2.4 3.5 5.1"/>`,
	"user":          `<circle cx="12" cy="8" r="4"/><path d="M4.5 20.5c.6-4 3.5-6 7.5-6s6.9 2 7.5 6"/>`,
	"tunnel":        `<path d="M4 12h16M15 7l5 5-5 5M9 7l-5 5 5 5"/>`,
	"server":        `<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>`,
	"shield":        `<path d="M12 3l7.5 3v5.5c0 4.6-3 7.9-7.5 9.5-4.5-1.6-7.5-4.9-7.5-9.5V6z"/>`,
	"chart":         `<path d="M4 20V10M10 20V4M16 20v-7M21 20H3"/>`,
	"gear":          `<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-2.7 1.1V21a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-2.8-1.1l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0-1.1-2.7H3a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.1-2.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 2.7-1.1V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 2.8 1.1l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0 1.1 2.7h.1a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1z"/>`,
	"map":           `<path d="M9 4L3.5 6.5v13L9 17l6 3 5.5-2.5v-13L15 7zM9 4v13M15 7v13"/>`,
	"route":         `<circle cx="6" cy="18.5" r="2.5"/><circle cx="18" cy="5.5" r="2.5"/><path d="M8.5 18.5H15a3.5 3.5 0 0 0 0-7H9a3 3 0 0 1 0-6h6.5"/>`,
	"layers":        `<path d="M12 3l9 5-9 5-9-5zM3.5 12.5L12 17l8.5-4.5M3.5 16.5L12 21l8.5-4.5"/>`,
	"key":           `<circle cx="8" cy="15.5" r="4.5"/><path d="M11.2 12.3L20 3.5M16.5 7l3 3"/>`,
	"lock":          `<rect x="4.5" y="10.5" width="15" height="10" rx="2"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/>`,
	"book":          `<path d="M5 4.5A1.5 1.5 0 0 1 6.5 3H19v18H6.5A1.5 1.5 0 0 1 5 19.5zM5 17.5h14M9 7.5h6"/>`,
	"palette":       `<path d="M12 3a9 9 0 1 0 0 18c1.5 0 2-1 1.7-2.2-.4-1.6.5-2.8 2.2-2.8H18a3 3 0 0 0 3-3.2C20.7 7 16.9 3 12 3z"/><path d="M7.5 12.5h.01M9.5 8h.01M14.5 7.5h.01"/>`,
	"bell":          `<path d="M6 10a6 6 0 1 1 12 0c0 5 2 6.5 2 6.5H4S6 15 6 10zM10 20a2.2 2.2 0 0 0 4 0"/>`,
	"search":        `<circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.3-4.3"/>`,
	"sun":           `<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"/>`,
	"moon":          `<path d="M20.5 13.5A8.5 8.5 0 1 1 10.5 3.5a6.7 6.7 0 0 0 10 10z"/>`,
	"menu":          `<path d="M4 7h16M4 12h16M4 17h16"/>`,
	"panel":         `<rect x="3" y="4" width="18" height="16" rx="2.5"/><path d="M9 4v16"/>`,
	"plus":          `<path d="M12 5v14M5 12h14"/>`,
	"x":             `<path d="M6 6l12 12M18 6L6 18"/>`,
	"check":         `<path d="M5 12.5l4.5 4.5L19 7.5"/>`,
	"check-circle":  `<circle cx="12" cy="12" r="9"/><path d="M8 12.3l2.7 2.7L16 9.5"/>`,
	"alert":         `<path d="M12 4L2.8 20h18.4zM12 10v4.5M12 17.3h.01"/>`,
	"alert-circle":  `<circle cx="12" cy="12" r="9"/><path d="M12 7.5v5M12 16h.01"/>`,
	"info":          `<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>`,
	"filter":        `<path d="M4 6h16M7 12h10M10 18h4"/>`,
	"more":          `<g fill="currentColor" stroke="none"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></g>`,
	"chevron-down":  `<path d="M6 9.5l6 6 6-6"/>`,
	"chevron-right": `<path d="M9.5 6l6 6-6 6"/>`,
	"chevron-left":  `<path d="M14.5 6l-6 6 6 6"/>`,
	"chevron-sort":  `<path d="M8 9.5l4-4 4 4M8 14.5l4 4 4-4"/>`,
	"logout":        `<path d="M14 4H6.5A1.5 1.5 0 0 0 5 5.5v13A1.5 1.5 0 0 0 6.5 20H14M17 8l4 4-4 4M21 12H10"/>`,
	"external":      `<path d="M14 4h6v6M20 4l-9 9M18 14v4.5a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 4 18.5v-11A1.5 1.5 0 0 1 5.5 6H10"/>`,
	"download":      `<path d="M12 4v11M7.5 11l4.5 4.5 4.5-4.5M4 20h16"/>`,
	"edit":          `<path d="M4 20l1-4.5L16.5 4a2.1 2.1 0 0 1 3 3L8.5 19z"/>`,
	"trash":         `<path d="M4 6.5h16M9 6.5V4h6v2.5M6.5 6.5l.8 13.5h9.4l.8-13.5M10 11v5M14 11v5"/>`,
	"file":          `<path d="M6 3h8l5 5v13H6zM14 3v5h5M9.5 13h5M9.5 17h5"/>`,
}

// icon renders a decorative inline SVG, 18px unless CSS sizes it.
func icon(name string) template.HTML {
	p, ok := iconPaths[name]
	if !ok {
		return ""
	}
	return template.HTML(`<svg width="18" height="18" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">` + p + `</svg>`) //nolint:gosec // Constant markup from the map above.
}
