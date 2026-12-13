"""Offline layout and responsive report controls."""

CSS = """
:root {
  color-scheme: light dark;
  --paper: light-dark(#f7faf9, #111b1e);
  --surface: light-dark(#fff, #17262a);
  --quiet: light-dark(#eef4f2, #1d3034);
  --ink: light-dark(#152a2c, #edf7f5);
  --muted: light-dark(#4e6565, #aac1bf);
  --border: light-dark(#d8e4e0, #354b50);
  --track: light-dark(#dde9e6, #334a4d);
  --mint: light-dark(#086963, #9be9d6);
  --red: light-dark(#b03347, #ff8999);
  --orange: light-dark(#a64b15, #ffb177);
  --green: light-dark(#097a60, #80e7bc);
  --grey: light-dark(#597071, #a9bdbd);
  --focus: light-dark(#076d68, #b0fae8);
  --mono: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace;
}
:root:has(#theme-light:checked) { color-scheme: light; }
:root:has(#theme-dark:checked) { color-scheme: dark; }
*, *::before, *::after { box-sizing: border-box; }
body { margin: 0; background: var(--paper); color: var(--ink); font: 14px/1.5 system-ui, sans-serif; }
h1, h2, p, ul, ol, pre { margin: 0; }
a { color: var(--mint); text-underline-offset: 3px; }
:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
.page { width: min(920px, calc(100% - 48px)); margin-inline: auto; }
.sr-only {
  position: absolute; width: 1px; height: 1px; overflow: hidden;
  padding: 0; clip-path: inset(50%); white-space: nowrap;
}
.skip-link {
  position: fixed; z-index: 4; top: 8px; left: 8px;
  transform: translateY(-180%); padding: 8px 12px; background: var(--surface);
}
.skip-link:focus { transform: none; }
.masthead { border-bottom: 1px solid var(--border); background: var(--surface); }
.masthead-content {
  display: flex; justify-content: space-between; align-items: center; gap: 12px; min-height: 62px;
}
.identity { display: flex; align-items: center; gap: 10px; min-width: 0; }
.mark {
  display: grid; place-items: center; flex: none; width: 33px; height: 33px;
  border-radius: 8px; background: #16413e; color: #b0f5dd; font: 750 14px/1 var(--mono);
}
h1 { font-size: 19px; font-weight: 750; letter-spacing: -.025em; overflow-wrap: anywhere; }
.theme-switch {
  display: flex; flex: none; min-width: 0; margin: 0; padding: 2px;
  background: var(--quiet); border: 1px solid var(--border); border-radius: 8px;
}
.theme-switch label {
  display: grid; place-items: center; cursor: pointer; padding: 0 10px; min-height: 33px;
  color: var(--muted); border-radius: 5px; font-size: 11px; font-weight: 690;
}
.theme-switch label:has(:checked) { background: var(--surface); color: var(--ink); }
.theme-switch label:has(:focus-visible) { outline: 2px solid var(--focus); }
main { padding: 22px 0 15px; }
h2 { font-size: 17px; line-height: 1.22; font-weight: 760; letter-spacing: -.023em; }
.scoreboard { padding: 15px 0 9px; background: var(--surface); border: 1px solid var(--border); border-radius: 13px; }
.score-row {
  display: grid; grid-template-columns: 144px minmax(0, 1fr); align-items: center;
  max-width: 740px; margin-inline: auto;
}
.overall, .category-link { display: grid; justify-items: center; align-content: center; gap: 3px; }
.overall { border-right: 1px solid var(--border); font-weight: 750; line-height: 1.15; }
.overall strong { font-size: 12px; color: var(--muted); }
.category-gauges { display: grid; grid-template-columns: repeat(4, minmax(0,1fr)); }
.category-link {
  padding: 5px 0; border-radius: 8px; text-decoration: none; color: var(--ink); font-weight: 690;
}
.category-link:hover { background: var(--quiet); }
.band-red { --tone: var(--red); }
.band-orange { --tone: var(--orange); }
.band-green { --tone: var(--green); }
.gauge {
  display: grid; place-items: center; position: relative; width: 66px; aspect-ratio: 1;
  color: var(--tone); font-variant-numeric: tabular-nums;
}
.gauge svg { position: absolute; inset: 0; width: 100%; height: 100%; fill: none; stroke-width: 7; }
.gauge-base { stroke: var(--track); }
.gauge-arc { stroke: currentColor; stroke-linecap: round; }
.gauge-arc.animated { animation: fill-ring .72s cubic-bezier(.18,.74,.31,1) both; }
@keyframes fill-ring { from { stroke-dasharray: 0 100; } }
.gauge-value { display: block; text-align: center; font-size: 23px; line-height: 1; font-weight: 780; letter-spacing: -.08em; }
.gauge-overall { width: 94px; }
.gauge-overall .gauge-value { font-size: 33px; }
.gauge-value small { display: block; margin-top: 3px; font: 650 9px/1 var(--mono); letter-spacing: 0; color: var(--muted); }
.gauge-section { width: 86px; flex: none; }
.gauge-section .gauge-value { font-size: 30px; }
.score-note { text-align: center; margin: 7px 0 0; color: var(--muted); font-size: 11px; }
.risk-summary {
  margin: 11px 0 17px; padding: 0 3px;
  font-size: 13px; font-weight: 550; line-height: 1.4;
}
.diagram, .priority-section {
  margin: 0 0 16px; padding: 13px 15px 12px; border: 1px solid var(--border);
  background: var(--surface); border-radius: 11px;
}
.flow { position: relative; margin-top: 8px; }
.flow ol {
  display: grid; grid-template-columns: repeat(6, minmax(0,1fr)); gap: 16px;
  padding: 0; list-style: none;
}
.lane { position: relative; min-width: 0; }
.node {
  display: grid; place-items: center; position: relative; min-height: 29px; margin: 0;
  border: 1px solid var(--border); border-radius: 5px; padding: 3px 1px;
  background: var(--quiet); text-align: center; font-size: 11px; line-height: 1.1; font-weight: 730;
}
.lane:not(:last-child) .node::before {
  content: ""; position: absolute; inset-inline-start: 100%; top: 50%; width: 17px;
  border-top: 1px solid var(--mint);
}
.lane:not(:last-child) .node::after {
  content: ""; position: absolute; inset-inline-start: calc(100% + 12px); top: calc(50% - 2px);
  width: 5px; height: 5px; transform: rotate(45deg);
  border: solid var(--mint); border-width: 1px 1px 0 0;
}
.request-dot {
  position: absolute; z-index: 1; top: 11px; left: 5px; width: 8px; height: 8px;
  border: 1px solid var(--surface); border-radius: 50%; background: var(--mint);
  box-shadow: 0 0 0 1px var(--mint); opacity: 0; pointer-events: none;
  animation: follow-path 1.45s .1s linear 1;
}
@keyframes follow-path {
  4%, 95% { opacity: 1; }
  to { left: calc(100% - 10px); opacity: 0; }
}
.severity-high { --severity: var(--red); }
.severity-medium { --severity: var(--orange); }
.severity-low { --severity: var(--grey); }
.pins { display: flex; flex-wrap: wrap; justify-content: center; gap: 3px; padding-top: 5px; }
.pin, .priority-number {
  display: inline-grid; place-items: center; min-width: 19px; min-height: 19px;
  padding: 0 3px; border: 1px solid color-mix(in srgb, var(--severity) 58%, var(--border));
  border-radius: 999px; color: var(--severity);
  background: color-mix(in srgb, var(--severity) 10%, var(--surface));
  font: 750 10px/1 var(--mono); text-decoration: none;
}
.pin:hover { color: var(--surface); background: var(--severity); }
.priority-section { padding-bottom: 3px; }
.priority-list { margin-top: 7px; }
summary { cursor: pointer; list-style: none; }
summary::-webkit-details-marker { display: none; }
.priority + .priority, .audit, .check-group { border-top: 1px solid var(--border); }
.priority > summary {
  min-height: 35px; padding: 5px 0; display: grid; align-items: center;
  grid-template-columns: 20px minmax(0, 1fr) minmax(110px, 215px) 88px 51px; gap: 8px;
}
.priority-risk { font-size: 13px; font-weight: 710; }
.priority-location, .fix-size { color: var(--muted); font-size: 11px; }
.priority-location { overflow: hidden; white-space: nowrap; text-overflow: ellipsis; }
.fix-size { text-align: right; }
.fix-toggle { text-align: right; color: var(--mint); font-size: 11px; font-weight: 760; white-space: nowrap; }
.fix-toggle span:last-child, .priority[open] .fix-toggle span:first-child { display: none; }
.priority[open] .fix-toggle span:last-child { display: inline; }
.priority-body { padding: 0 0 10px 28px; }
.priority-body > p { margin-bottom: 6px; font-size: 12px; overflow-wrap: anywhere; }
.category { margin-top: 16px; scroll-margin-top: 10px; }
.category + .category { margin-top: 22px; }
.category-header {
  display: flex; align-items: center; gap: 15px; min-height: 106px; padding-block: 8px;
  border-top: 1px solid var(--border);
}
.category-header h2 { font-size: 24px; margin-bottom: 3px; }
.category-header p { font-size: 13px; color: var(--muted); line-height: 1.35; }
.score-scale {
  display: flex; gap: 12px; list-style: none; padding: 0; margin-top: 5px;
  color: var(--muted); font: 600 10px/1.4 var(--mono);
}
.score-scale li::before {
  content: ""; display: inline-block; width: 6px; height: 6px; border-radius: 50%;
  margin-right: 5px; background: var(--tone);
}
.audit-row {
  display: grid; align-items: center;
  grid-template-columns: 10px minmax(0,1fr) minmax(0,max-content) 10px;
  min-height: 34px; padding: 4px 8px; gap: 8px;
}
.audit-row:target { background: var(--quiet); box-shadow: inset 2px 0 var(--mint); }
.audit-row:hover, .check-group > summary:hover, .priority > summary:hover { background: var(--quiet); }
.audit[open] > summary { background: var(--quiet); }
.audit-title { font-size: 13px; font-weight: 690; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.audit-impact { color: var(--muted); font-size: 11px; text-align: right; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.severity-icon { display: block; width: 8px; height: 8px; background: var(--severity); border-radius: 50%; }
.severity-icon.severity-high { clip-path: polygon(50% 0,100% 100%,0 100%); border-radius: 0; }
.severity-icon.severity-low { background: transparent; border: 1.5px solid var(--severity); }
.chevron {
  display: inline-block; justify-self: center; width: 6px; height: 6px;
  border: solid var(--grey); border-width: 0 1.5px 1.5px 0; transform: rotate(45deg) translateY(-2px);
}
details[open] > summary .chevron { transform: rotate(225deg) translateY(-2px); }
.audit-body { padding: 9px 12px 11px 26px; border-top: 1px solid var(--border); background: var(--surface); }
.audit-body > p { margin-bottom: 5px; font-size: 13px; }
.audit-site + .audit-site { margin-top: 8px; }
.source-location { font: 650 11px/1.3 var(--mono); color: var(--muted); overflow-wrap: anywhere; }
.fix-content { margin-top: 4px; }
.fix-kind, .detail-label { display: block; margin-bottom: 3px; color: var(--muted); font-size: 11px; }
.fix-kind { margin-top: 6px; font-weight: 730; }
.diff { display: grid; grid-template-columns: repeat(2,minmax(0,1fr)); gap: 8px; }
pre {
  padding: 6px 8px; border: 1px solid var(--border); border-radius: 5px; background: var(--quiet);
  font: 11px/1.45 var(--mono); white-space: pre-wrap; overflow-wrap: anywhere;
}
code { font: inherit; }
.source-line { border-left: 3px solid var(--orange); }
.diff-before { border-left: 3px solid var(--red); }
.diff-after { border-left: 3px solid var(--green); }
.rule-meta { margin-top: 6px; color: var(--muted); font: 600 10px/1.4 var(--mono); }
.rule-meta a { color: inherit; }
.check-group > summary {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 5px 11px 5px 8px; min-height: 31px; font-size: 12px; color: var(--muted); font-weight: 650;
}
.check-group:last-child { border-bottom: 1px solid var(--border); }
.check-group-body { padding: 3px 8px 8px; color: var(--muted); font-size: 12px; }
.check-group-body ul { padding-inline-start: 16px; }
.coverage { padding: 15px; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); }
.run-info { margin-top: 14px; padding: 11px 0 22px; border-top: 1px solid var(--border); }
.run-info ul {
  display: flex; flex-wrap: wrap; gap: 4px 16px; padding: 0; list-style: none;
  color: var(--muted); font-size: 11px;
}
@media (max-width: 610px) {
  .page { width: calc(100% - 24px); }
  .masthead-content { min-height: 55px; }
  .theme-switch label { min-height: 35px; padding: 0 7px; }
  h1 { font-size: 16px; }
  main { padding-top: 12px; }
  .scoreboard { padding-top: 11px; }
  .score-row { grid-template-columns: minmax(55px, .93fr) minmax(0, 4fr); }
  .category-link, .overall { font-size: 11px; }
  .overall strong { font-size: 10px; }
  .gauge { width: 43px; }
  .gauge-value { font-size: 16px; }
  .gauge-overall { width: 54px; }
  .gauge-overall .gauge-value { font-size: 20px; }
  .gauge-value small { font-size: 7px; }
  .gauge-section { width: 65px; }
  .gauge-section .gauge-value { font-size: 24px; }
  .risk-summary { margin: 9px 0 11px; font-size: 12px; }
  .diagram, .priority-section { padding: 9px 8px 7px; margin-bottom: 12px; }
  .flow ol { gap: 7px; }
  .node { font-size: 9px; min-height: 28px; }
  .lane:not(:last-child) .node::before { width: 8px; }
  .lane:not(:last-child) .node::after { inset-inline-start: calc(100% + 3px); width: 4px; height: 4px; }
  .pin, .priority-number { min-width: 16px; min-height: 16px; font-size: 9px; }
  .pins { gap: 2px; }
  .priority-section { padding-bottom: 2px; }
  .priority > summary {
    grid-template-columns: 16px minmax(0,1fr) max-content max-content max-content;
    gap: 5px; min-height: 37px;
  }
  .priority-risk { font-size: 11px; }
  .priority-location, .fix-size, .fix-toggle { font-size: 10px; }
  .priority-body { padding-inline-start: 0; }
  .category { margin-top: 10px; }
  .category + .category { margin-top: 17px; }
  .category-header { gap: 10px; min-height: 82px; }
  .category-header h2 { font-size: 21px; }
  .category-header p { font-size: 12px; }
  .audit-row { min-height: 37px; gap: 5px; padding-inline: 4px; }
  .audit-title { font-size: 12px; }
  .audit-impact { font-size: 10px; max-width: 19ch; }
  .impact-extra, .priority-file { display: none; }
  .check-group > summary { min-height: 34px; }
  .diff { grid-template-columns: 1fr; }
}
@media (prefers-reduced-motion: reduce), print {
  .request-dot { display: none; }
  .gauge-arc.animated { animation: none; }
}
@media print {
  :root, :root:has(#theme-dark:checked) { color-scheme: light; }
  @page { margin: 13mm; }
  .page { width: 100%; }
  .theme-switch, .skip-link, .chevron { display: none; }
  main { padding-top: 8px; }
  .diagram, .scoreboard, .priority, .audit { break-inside: avoid; }
  .category-header { break-after: avoid; }
  .mark, .pin, .score-scale li::before { print-color-adjust: exact; }
}
"""
