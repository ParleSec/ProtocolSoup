// Package gel gives server-rendered pages the ProtocolSoup Global Expression
// Language. tokens.css and wordmark-dark.svg are generated copies of
// design/tokens.css and design/brand/wordmark-dark.svg (run
// `node design/sync-tokens.mjs` from the repo root; never edit them here), so
// these pages use the same --ps-* roles and the same wordmark artwork as the
// app and carry no literal colours of their own.
package gel

import (
	_ "embed"
	"html/template"
)

//go:embed tokens.css
var tokensCSS string

//go:embed wordmark-dark.svg
var wordmarkSVG string

// pageCSS styles a server-rendered page with the token roles: indigo-black
// canvas, bordered panels, the mono voice, cyan interactive controls with
// visible focus, protocol hues for identity only, and status as icon + label +
// colour. A page is either a document (main) or, for a page that asks the
// End-User for something, a centred card (body.centered and main.card).
const pageCSS = `
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  padding: 24px 16px;
  background: var(--ps-bg-base);
  color: var(--ps-fg);
  font-family: var(--ps-font-mono);
  font-size: var(--ps-text-body);
  line-height: 1.6;
}
main { max-width: 720px; margin: 0 auto; }
h1, h2 { overflow-wrap: anywhere; }
h1 { font-size: var(--ps-text-heading); line-height: 1.3; letter-spacing: var(--ps-tracking-heading); margin: 0 0 4px; }
h2 { font-size: var(--ps-text-body); color: var(--ps-fg-muted); text-transform: uppercase; letter-spacing: 0.08em; margin: 24px 0 8px; }
p { margin: 0 0 8px; }
a { color: var(--ps-interactive); }
code { font: inherit; overflow-wrap: anywhere; }
.muted { color: var(--ps-fg-muted); }
.lede { margin: 0 0 16px; color: var(--ps-fg-muted); }
.brand svg { display: block; height: 24px; width: auto; margin: 0 0 24px; }

body.centered { display: grid; place-items: center; }
.card {
  width: 100%;
  max-width: 440px;
  padding: 24px;
  background: var(--ps-glass);
  border: 1px solid var(--ps-border-default);
  border-radius: var(--ps-radius-panel);
}
@media (min-width: 480px) { .card { padding: 32px; } }
.card header { margin: 0 0 24px; text-align: center; }
.card .brand svg { margin: 0 auto 20px; }
.badge {
  display: inline-block;
  margin: 8px 0 0;
  padding: 2px 12px;
  font-size: var(--ps-text-caption);
  font-weight: 600;
  background: color-mix(in srgb, currentColor 10%, transparent);
  border: 1px solid color-mix(in srgb, currentColor 30%, transparent);
  border-radius: var(--ps-radius-pill);
}
.protocol-oauth2 { color: var(--ps-protocol-oauth2); }
.protocol-oidc { color: var(--ps-protocol-oidc); }
.protocol-saml { color: var(--ps-protocol-saml); }
.subject {
  margin: 0 0 16px;
  padding: 12px 16px;
  text-align: center;
  color: var(--ps-fg-muted);
  background: var(--ps-bg-raised);
  border: 1px solid var(--ps-border-subtle);
  border-radius: var(--ps-radius-control);
  overflow-wrap: anywhere;
}
.subject strong { color: var(--ps-fg); font-weight: 600; }
.subject img { display: block; max-width: 100%; max-height: 64px; margin: 0 auto 12px; border-radius: var(--ps-radius-control); }
.subject .detail { display: block; margin: 4px 0 0; font-size: var(--ps-text-caption); }
.subject .detail a { margin: 0 8px; }

.panel {
  background: var(--ps-bg-raised);
  border: 1px solid var(--ps-border-default);
  border-radius: var(--ps-radius-panel);
  padding: 16px;
  margin: 0 0 16px;
}
dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 0; }
dt { color: var(--ps-fg-muted); }
dd { margin: 0; overflow-wrap: anywhere; }

.status { display: inline-flex; align-items: center; gap: 8px; font-weight: 600; }
.notice {
  display: flex;
  gap: 8px;
  margin: 0 0 16px;
  padding: 12px;
  background: color-mix(in srgb, currentColor 10%, transparent);
  border: 1px solid color-mix(in srgb, currentColor 20%, transparent);
  border-radius: var(--ps-radius-control);
}
.status svg, .notice svg { width: 18px; height: 18px; flex: none; }
.notice svg { margin-top: 2px; }
.status-success { color: var(--ps-status-success); }
.status-danger { color: var(--ps-status-danger); }
.status-warning { color: var(--ps-status-warning); }

form { margin: 0; }
label { display: block; margin: 16px 0 6px; color: var(--ps-fg-muted); }
form > label:first-of-type { margin-top: 0; }
input {
  width: 100%;
  min-height: 44px;
  padding: 10px 12px;
  font: inherit;
  font-size: 1rem;
  color: var(--ps-fg);
  background: var(--ps-bg-raised);
  border: 1px solid var(--ps-border-default);
  border-radius: var(--ps-radius-control);
}
input::placeholder { color: var(--ps-fg-subtle); }
input.user-code { letter-spacing: 0.18em; text-transform: uppercase; }
button {
  display: block;
  width: 100%;
  min-height: 44px;
  margin: 20px 0 0;
  padding: 10px 16px;
  font: inherit;
  font-size: 1rem;
  font-weight: 600;
  color: var(--ps-bg-base);
  background: var(--ps-interactive);
  border: 1px solid var(--ps-interactive);
  border-radius: var(--ps-radius-control);
  cursor: pointer;
  transition: opacity var(--ps-duration-hover) var(--ps-ease-out), background var(--ps-duration-hover) var(--ps-ease-out);
}
button:hover { opacity: 0.9; }
button.quiet {
  margin-top: 10px;
  font-weight: 400;
  color: var(--ps-fg-muted);
  background: transparent;
  border-color: var(--ps-border-strong);
}
button.quiet:hover { opacity: 1; color: var(--ps-fg); background: var(--ps-glass); }
a:focus-visible, button:focus-visible, input:focus-visible {
  outline: 2px solid var(--ps-focus-ring);
  outline-offset: 2px;
}

.demo-users { margin: 24px 0 0; padding: 20px 0 0; border-top: 1px solid var(--ps-border-default); }
.demo-users h2 { margin: 0 0 12px; }
button.demo-user {
  margin: 0 0 8px;
  padding: 10px 12px;
  text-align: left;
  font-size: inherit;
  font-weight: 400;
  color: var(--ps-fg);
  background: var(--ps-bg-raised);
  border-color: var(--ps-border-subtle);
}
button.demo-user:hover {
  opacity: 1;
  background: color-mix(in srgb, var(--ps-interactive) 10%, transparent);
  border-color: color-mix(in srgb, var(--ps-interactive) 30%, transparent);
}
.demo-user span { display: block; overflow-wrap: anywhere; }
.demo-user .name { font-weight: 600; }
.demo-user .email { font-size: var(--ps-text-caption); color: var(--ps-fg-muted); }
.scopes, .note { margin: 16px 0 0; font-size: var(--ps-text-caption); color: var(--ps-fg-muted); }
.scopes span {
  display: inline-block;
  margin: 2px;
  padding: 0 8px;
  color: var(--ps-fg);
  background: var(--ps-glass);
  border: 1px solid var(--ps-border-default);
  border-radius: var(--ps-radius-inline);
}

ul.checks { list-style: none; margin: 0; padding: 0; }
ul.checks li { padding: 8px 0; border-top: 1px solid var(--ps-border-subtle); }
ul.checks li:first-child { border-top: none; }
.check-detail { display: block; overflow-wrap: anywhere; }
.check-ref { display: block; color: var(--ps-fg-muted); font-size: var(--ps-text-caption); }
pre {
  margin: 0;
  padding: 12px;
  overflow-x: auto;
  font: inherit;
  font-size: var(--ps-text-data);
  background: var(--ps-bg-base);
  border: 1px solid var(--ps-border-subtle);
  border-radius: var(--ps-radius-control);
}
@media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
`

// PageCSS is the stylesheet for a server-rendered page: the tokens followed
// by the shared page rules.
func PageCSS() template.CSS {
	return template.CSS(tokensCSS + pageCSS)
}

// Wordmark is the ProtocolSoup wordmark artwork as an inline <svg> that names
// itself "ProtocolSoup" (role="img" with a <title>). Place it in an element of
// class "brand". It is drawn for the dark canvas these pages use.
var Wordmark = template.HTML(wordmarkSVG)

// Lucide icon bodies (lucide.dev, ISC licence) for status shown as icon +
// label + colour. Each is drawn in a 24x24 viewBox with currentColor strokes.
var (
	IconSuccess = template.HTML(`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/></svg>`)
	IconDanger  = template.HTML(`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/></svg>`)
	IconWarning = template.HTML(`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>`)
)
