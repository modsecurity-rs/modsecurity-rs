# Suggestions for the original projects

Drafts of comments and issues for the projects this engine follows, about
things found here that they could use too. One section per suggestion,
with its status. The text to post is what is between the two lines.

## CRS issue 5062: characters turned into ASCII by `t:urlDecodeUni`

- **Where:** <https://github.com/coreruleset/coreruleset/issues/5062>
- **Status:** draft, not posted.
- **Before posting:** fill in "review performed" at the end. CRS asks for
  it when an AI tool helped
  ([AI-CONTRIBUTIONS.md](https://github.com/coreruleset/coreruleset/blob/main/AI-CONTRIBUTIONS.md)).
- **Here:** fixed in `acc1cbd`; see "Transformations" in
  [MIGRATION.md](MIGRATION.md).

---

I think this one can be fixed outside libinjection. By the time libinjection sees the value it really is `0|@`: the transformations made that, as the table in the report shows. `t:utf8toUnicode` writes `따` as `%ub530`, and `t:urlDecodeUni` keeps only the low byte of a code point that isn't in the unicode map. libmodsecurity 3.0.18 gives the same match, with `SecUnicodeMapFile unicode.mapping 20127` too, because that map has no Korean.

I work on [modsecurity-rs](https://github.com/modsecurity-rs/modsecurity-rs), a Rust implementation of libmodsecurity, and we changed this there. When a unicode map is loaded, a character that isn't in it stays that character, in UTF-8. Characters in the map, code points below U+0100 and full-width ASCII decode as before. The request from this issue no longer matches 942100.

I measured it with CRS main (4.32.0-dev) and `modsecurity.conf-recommended`:

| Blocked requests | Before | After |
|---|---|---|
| 11,000 messages in 11 languages, PL1 | 76 | 0 |
| The same messages, PL2 | 500 | 0 |
| 216 attacks written with characters from the map, PL1 | 216 | 216 |
| 4,518 attacks written with characters whose low byte is the punctuation, PL1 | 4,487 | 1,003 |

The messages come from software translation catalogs, with the ASCII removed, 1,000 per language. At PL1 every match was 942100, mostly on Thai and Arabic. At PL2 it was mostly 942120, on about 20% of the Russian and Ukrainian messages. That is #3793, with the same cause: `имо` becomes `8<>`.

The last row is the price. `ħ` (U+0127) is no longer read as `'`, so an attack written that way is missed if the application behind the WAF cuts characters down to one byte. We decided that was worth it, but it is a real loss of detection.

Two limits:

- The change needs a unicode map. Without one we kept the low byte, because ModSecurity's own unit tests expect it.
- 942100 has `multiMatch`, so it also inspects the `%uXXXX` text between the two transformations. The change does nothing for the two sentences in the report that matched there, and I couldn't reproduce such a match with about 2,000 quoted Korean messages of my own.

This would be a change in the engines, not in CRS. Would you see it as an acceptable trade-off for the CRS rules? If so, I can propose it to ModSecurity, and I'm happy to share the test data.

- **tools used**: Claude Code (Opus 5.6)
- **assisted with**: finding the cause, the change in modsecurity-rs, the measurements, drafting this comment
- **review performed**: _to fill in_

---
