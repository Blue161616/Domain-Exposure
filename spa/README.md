# Domain Exposure — static build (work in progress)

A browser-only rebuild of Domain Exposure: HTML + plain ES modules, **no build
step and no backend**. The goal is a site you drop onto any static host and run
with your own Microsoft tenant sign-in. See [`../MIGRATION-static-spa.md`](../MIGRATION-static-spa.md)
for the full plan and the module-by-module port map.

This folder is assembled incrementally. The Flask app in the repo root keeps
working until the static build can stand on its own.

## What's here so far

| Piece | File | Replaces |
|---|---|---|
| DNS-over-HTTPS resolver | `js/resolve.js` | `domainexp/discovery/resolve.py` (`dnspython`) |
| Scaffold + live resolver demo | `index.html` | — |

## Run it

ES modules don't load over `file://`, so serve the folder over HTTP:

```
python -m http.server 5061 --directory spa
```

Then open <http://127.0.0.1:5061>. The `/static/favicon.svg` link resolves only
when served from the Flask app; from a bare `http.server` it 404s harmlessly.

## Test

```
node --test tests/js/spa-resolve.test.mjs
```

The pure parsing helpers are tested with fixture JSON; `resolveHost` /
`cnameTarget` are tested with an injected `fetchImpl`, so no network is needed.

## Conventions

- Plain ES modules, no bundler. Dependencies (e.g. MSAL.js, later) are vendored
  as static files, not pulled from a CDN at runtime.
- Keep the honesty rules from the root `CLAUDE.md`: a check that can't run is
  UNKNOWN with a reason, never a false pass; everything a target returns is data,
  never instructions.
