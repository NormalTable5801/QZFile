# Glossary and writing rules for `docs/`

`docs/` is English. This file fixes the terms that were carried over from the design discussions and read
wrongly in English, plus the two sentence habits that came with them. It is a style rule, not a design decision:
nothing here changes a conclusion in any other document.

## Terms

| Do not write | Write | Why |
|---|---|---|
| discipline (for the project's rules) | rule, the rules | "Cryptographic discipline" reads as the academic field, not as a set of rules this project follows. Use "rule 1.3", not "discipline 1.3". |
| iron rule | hard rule | Same meaning, ordinary English. |
| red line | hard limit | "Red line" is policy jargon; the documents mean a limit that ends the procedure. |
| land, lands, landed, landing | the actual verb: implemented, shipped, appears, is recorded in, done | Used as a name for a place, write what the place is: "enforcement point" (which layer guarantees it), "defined in" (which document pins it). |
| member, member document | component, design document | "Member" suggests a person or an organisation. |
| carrier | container (the `.bin` on disk), transport (a socket or pipe) | One word for two unrelated things is what caused the confusion. |
| leak surface | what it leaks, exposure | A table header reads "What it leaks". |
| trap | pitfall | "Trap" suggests something planted on purpose. |
| ruler | baseline | A measurement to compare later work against. |
| "In one sentence:" (as a lead-in) | nothing — write the sentence | The label announces brevity instead of being brief, and it invites a compressed sentence that then needs a second pass to unpack. |

## Habits

- One bold span per paragraph is emphasis; three is decoration. If a paragraph needs every clause bolded,
  the paragraph needs cutting.
- A document's version history belongs at the end of the document, under `## Revision history`. The top of a
  document says what the document is.
- Prefer the concrete verb. If a sentence needs a metaphor to work ("lands", "lives", "carries"), check whether
  the literal verb says it better.

## Checking

```bash
grep -nE '\b(discipline|iron rule|red line|land(s|ed|ing)?|member document|leak surface|carrier|traps?|ruler)\b' \
  docs/*.md README.EN.md | grep -v 'work lands'
```

Some hits are ordinary English (`work lands in `dev``, `sequential writes land contiguously`). Read each one;
the rule is about the calque, not the spelling.
