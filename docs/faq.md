# FAQ

**Does anything leave my machine?**
Only your own API traffic, redacted, to the upstream you configured — model downloads you ask for (verified against pinned SHA-256s), and GitHub when you run `parda update`. parda never looks for updates by itself. No telemetry.

**Why numbered tags instead of `[REDACTED]`?**
`[NAME_1]` and `[NAME_2]` are two people, and `[NAME_1]` stays the same person everywhere, so the AI can still reason about who did what, and parda can put the right value back.

**Can it use realistic stand-ins instead?**
Yes: `parda config set replace.style surrogate`. "Priya Sharma" becomes "Meera Seshadri", and an Aadhaar number becomes another one that passes the checksum, so tools that validate their input keep working. You can no longer see at a glance what was replaced.

**Can the AI see the real value anyway?**
Not from text parda caught. Gaps: names nothing gives away (add important people with `parda add`), PII inside images and binary documents (forwarded unscanned in v0.1, visible in the TUI), and facts the model already knows publicly.

**What if a stand-in is a real person's name?**
Stand-ins are real-looking names on purpose. parda keeps them unambiguous: a stand-in is never reused for two people in a scope, never equals a real value it has seen, and if your own text happens to contain a stand-in name it gets its own mapping so restore cannot mix them up.

**How fast is it?**
Rules and names: 0.2 to 0.3 ms for a typical message. The optional model: tens of milliseconds per paragraph. Agents resend the whole conversation every turn; parda caches by fragment, so only new text costs model time. `parda-bench latency` measures your machine.

**Do I need the model?**
No. Without it parda hides 87 to 94 of 100 personal values in documents it has never seen, with it 92 to 97. It works offline either way.

**What happens if the model crashes?**
In `strict` mode (default) the request is refused with `parda_ml_unavailable` — nothing is sent unredacted. `fast` mode continues with rules and your names list.

**Where is the mapping stored? Can I delete it?**
`data/vault.db`, real values encrypted with a key in your OS keychain. `parda vault wipe` deletes mappings; unused mappings expire after `vault.ttl_days` (30). After a wipe, old answers can no longer be restored.

**Does it work offline / with local models?**
Yes — point `proxy.openai_upstream` at Ollama, LM Studio or vLLM. (With a fully local model you may not need parda at all, but it is handy for shared servers.)

**Hinglish, Devanagari, emoji?**
Supported. Rules and restore are UTF-8 safe; the dictionary matches Devanagari names; the default model was checked on Hinglish chat text.

**Is this a DLP product?**
No: it is a personal tool. It has no central policy server and makes no compliance claims.
