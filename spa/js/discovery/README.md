# Discovery data

## psl-icann.js — Public Suffix List (ICANN section)

- **What:** the ICANN rules of the [Public Suffix List](https://publicsuffix.org/),
  used by `psl.js` to derive the registrable domain of a host (e.g.
  `app.contoso.co.uk` → `contoso.co.uk`).
- **Source:** extracted from the exact snapshot bundled with the Python app's
  `tldextract` dependency, so this build's `registrableDomain` matches
  `domainexp/discovery/apex.py` byte-for-byte. Verified identical across the PSL
  edge cases (multi-label ccTLDs, `*` wildcards, `!` exceptions) in
  `tests/js/spa-discovery.test.mjs`.
- **Why the ICANN section only:** `tldextract` runs with
  `include_psl_private_domains=False` by default, so it uses the ICANN rules and
  not the PRIVATE section. Matching that keeps the two implementations in step.

### Regenerate

When `tldextract`'s snapshot updates, rebuild the data module from it:

```python
import json
snap = json.load(open(".venv/Lib/site-packages/tldextract/.suffix_cache/"
                      "publicsuffix.org-tlds/<hash>.tldextract.json", encoding="utf-8"))
icann = sorted(set(snap[0]))  # list 0 = the ICANN set tldextract uses by default
header = "// Public Suffix List (ICANN section) — see js/discovery/README.md\n\n"
body = "export const PSL_ICANN = `" + "\n".join(icann) + "`.split(\"\\n\");\n"
open("spa/js/discovery/psl-icann.js", "w", encoding="utf-8", newline="\n").write(header + body)
```

Then re-run `node --test tests/js/spa-discovery.test.mjs` to confirm parity.
