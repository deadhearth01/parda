<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/parda-logo-dark.svg">
    <img src="assets/logo/parda-logo.svg" alt="parda" width="340">
  </picture>
</p>

<h3 align="center">A curtain between your personal data and the AI.</h3>

<p align="center">
  parda runs on your computer. Before a message leaves for ChatGPT, Claude, Gemini or your coding agent,<br>
  it swaps names, numbers, IDs and passwords for tags. You read the answer with the real values back in place.
</p>

<p align="center">
  <a href="#install"><img src="assets/readme/buttons/install.svg" alt="Install" height="42"></a>
  <a href="assets/film/parda.mp4?raw=true"><img src="assets/readme/buttons/film.svg" alt="Film with sound" height="42"></a>
  <a href="#how"><img src="assets/readme/buttons/how.svg" alt="How it works" height="42"></a>
  <a href="#results"><img src="assets/readme/buttons/results.svg" alt="Test results" height="42"></a>
  <a href="#docs"><img src="assets/readme/buttons/docs.svg" alt="Docs" height="42"></a>
</p>

<p align="center">
  <a href="assets/film/parda.mp4?raw=true"><img src="assets/film/parda.webp" alt="Film: a message with a name, a phone number and a PAN flies straight to the AI companies. Then a violet curtain drops in between. Behind it every value turns into a tag, the AI sees only tags, and the answer comes back with the real name." width="100%"></a>
  <br><sub>32 seconds. Click it to get the version with sound (MP4, 7 MB).</sub>
</p>

<p align="center">
  <a href="https://github.com/deadhearth01/parda/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/deadhearth01/parda/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="#license"><img alt="License: Apache-2.0 or MIT" src="assets/readme/badges/license.svg" height="22"></a>
  <a href="#install"><img alt="Rust 1.89 or newer" src="assets/readme/badges/rust.svg" height="22"></a>
  <a href="#install"><img alt="Runs on macOS, Linux and Windows" src="assets/readme/badges/systems.svg" height="22"></a>
  <a href="#why"><img alt="Works offline" src="assets/readme/badges/offline.svg" height="22"></a>
  <a href="CONTRIBUTING.md"><img alt="Pull requests welcome" src="assets/readme/badges/welcome.svg" height="22"></a>
</p>

<br>

<h2><img src="assets/readme/icons/message.svg" width="30" align="center" alt="">&nbsp; What it does</h2>

<img src="assets/readme/message.svg" width="100%" alt="You type: Send the offer to Priya Sharma at priya.s@mail.in with PAN ABCPE1234F. The AI gets: Send the offer to [NAME_1] at [EMAIL_1] with PAN [PAN_1]. You read: Done. The offer for Priya Sharma is on its way to priya.s@mail.in.">

The AI still understands the task: it knows that `[NAME_1]` is a person and `[EMAIL_1]` an address. The same person always gets the same tag, so it can follow who did what. *parda* (पर्दा) is the Hindi and Urdu word for curtain.

<a id="why"></a>
<h2><img src="assets/readme/icons/why.svg" width="30" align="center" alt="">&nbsp; Why you want it</h2>

<img src="assets/readme/features.svg" width="100%" alt="Works offline: no account, no parda server. Instant: about 0.3 ms for a message. Answers stay normal: only the AI sees tags. Safe when unsure: text that parda cannot check is not sent. Locked away: real values are stored encrypted. Easy to undo: pause it, or let it put every setting back.">

<a id="install"></a>
<h2><img src="assets/readme/icons/install.svg" width="30" align="center" alt="">&nbsp; Install</h2>

<p>
  <a href="#macos"><img src="assets/readme/buttons/macos.svg" alt="macOS" height="42"></a>
  <a href="#linux"><img src="assets/readme/buttons/linux.svg" alt="Linux" height="42"></a>
  <a href="#windows"><img src="assets/readme/buttons/windows.svg" alt="Windows" height="42"></a>
  <a href="#source"><img src="assets/readme/buttons/source.svg" alt="From source" height="42"></a>
</p>

You need [Rust](https://rustup.rs) for now. Building takes 5 to 10 minutes, once.

<a id="macos"></a>
**macOS**

First `xcode-select --install`, if you do not have Apple's build tools yet. Then:

```sh
cargo install --git https://github.com/deadhearth01/parda parda --locked
```

<a id="linux"></a>
**Linux** (Debian, Ubuntu)

```sh
sudo apt install build-essential pkg-config libxcb1-dev libxcb-randr0-dev libxcb-shape0-dev \
  libxcb-xfixes0-dev libxdo-dev libxkbcommon-dev libdbus-1-dev libnss3-tools
cargo install --git https://github.com/deadhearth01/parda parda --locked
```

<a id="windows"></a>
**Windows** (PowerShell, with the C++ build tools of Visual Studio)

```powershell
cargo install --git https://github.com/deadhearth01/parda parda --locked
```

<details>
<summary><code>out of memory</code> or <code>The paging file is too small</code>?</summary>

<br>

The build compiles many pieces at once, one per processor core, and that can take more memory than is free. Close big programs and build fewer at a time:

```
cargo install --git https://github.com/deadhearth01/parda parda --locked -j 2 --config profile.release.lto=false
```

If that is still too much, use `-j 1`.

</details>

<a id="source"></a>
**From source**

```sh
git clone https://github.com/deadhearth01/parda && cd parda
cargo build --release -p parda
./target/release/parda
```

<details>
<summary>One-line installers without Rust: they come with the first release</summary>

<br>

These download a finished program. They work as soon as the first version is on the [releases page](https://github.com/deadhearth01/parda/releases), not before.

macOS and Linux:

```sh
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/deadhearth01/parda/releases/latest/download/parda-installer.sh | sh
```

Windows:

```powershell
powershell -c "irm https://github.com/deadhearth01/parda/releases/latest/download/parda-installer.ps1 | iex"
```

</details>

### Then turn it on

```sh
parda protect
```

That is all. It finds your AI tools and browsers, asks before it changes anything, and then runs in the background. See for yourself:

```console
$ parda check "Ask Priya Sharma, 98765 43210"
Found 2:
  Person           Priya Sharma  →  [NAME_1]
  Phone            98765 43210  →  [PHONE_1]

An AI would receive:
Ask [NAME_1], [PHONE_1]
```

<a id="update"></a>
### Update, remove, install again

```sh
parda update
```

gets the newest version. It is built beside the one you have and takes over only if it starts, so parda keeps protecting you meanwhile. `parda update --check` only looks.

```sh
parda uninstall
```

puts your AI tools back as they were and removes parda. Your settings and names stay for next time; `parda uninstall --data` deletes them too. To install it again, use the install command above.

<details>
<summary><code>parda update</code> or <code>parda protect</code> is unknown?</summary>

<br>

Then you have an old parda, from before these commands. Install the new one over it:

```sh
parda stop
cargo install --git https://github.com/deadhearth01/parda parda --locked --force
```

If they are still unknown, another old copy comes first on your computer. `which -a parda` lists them all; delete the ones that are not in `.cargo/bin`, and open a new terminal.

</details>

<a id="how"></a>
<h2><img src="assets/readme/icons/how.svg" width="30" align="center" alt="">&nbsp; How it works</h2>

<img src="assets/readme/how-it-works.svg" width="100%" alt="On your computer, parda stands between your AI tools and the AI company. 1. Find: names, numbers, IDs and keys are found in under a millisecond. 2. Swap: each one becomes a tag, and the real value stays in a locked file. 3. Send: only the tagged message goes on to the AI you use. 4. Restore: tags in the answer turn back into the real values.">

parda is not an AI and calls none itself. Your tool talks to parda on your own machine, and parda passes the tagged message on to the AI you already use, with your own key or login.

**Four layers look at every message.** The first three are always on and need no download:

<img src="assets/readme/layers.svg" width="100%" alt="1. Your list: people and words you add. 2. Rules: shapes of IDs, cards and keys, proved with their checksums, 20 ms per MB. 3. Names: 149,000 names and words, letter patterns and the words around, 30 ms per MB. 4. Small model, optional: finds about 3 more in every 100 values, tens of ms.">

The full story, from checksums to streamed answers, is in [How parda works](docs/how-it-works.md).

<h2><img src="assets/readme/icons/works.svg" width="30" align="center" alt="">&nbsp; Works with</h2>

<img src="assets/readme/works-with.svg" width="100%" alt="Coding agents and command line: Claude Code, Codex, Gemini CLI, OpenCode, Qwen Code, Crush, llm. AI websites: ChatGPT, Claude, Gemini, Copilot, Perplexity, DeepSeek, Mistral and more, 38 sites. Your own code: Python, Node.js, curl, OpenRouter, Ollama, Groq, Hugging Face and more, 30 services.">

| Where you use AI | What to do |
|---|---|
| **Coding agents, command-line tools** | Nothing more: `parda protect` sets them up. For one start of any program: `parda run gemini` |
| **AI websites and their desktop apps** | `parda protect` asks once to approve a certificate. Only AI sites go through parda; your bank and mail never do. Beta on macOS and Windows |
| **Your own scripts** | `parda run python app.py` |
| **Any other app** | Copy your text, press <kbd>⌘</kbd><kbd>⌥</kbd><kbd>V</kbd> or <kbd>Ctrl</kbd><kbd>Alt</kbd><kbd>V</kbd>: the tagged version is pasted. Copy the answer, and the real values are back |

**Not covered:** the built-in models of Cursor and Windsurf, Amp, and Amazon Bedrock, because their messages cannot be read or changed on the way. `parda apps` tells you for each tool on your computer. Aider, Goose and GitHub Copilot CLI are set up the same way as the others but have not been tested yet.

<h2><img src="assets/readme/icons/finds.svg" width="30" align="center" alt="">&nbsp; What it finds</h2>

<img src="assets/readme/finds.svg" width="100%" alt="People, contact details, Indian IDs, IDs of some 20 other countries, money, secrets, work and health numbers, and your own list.">

It reads sentences, lists, tables and CSV, in English, Hinglish and Indian scripts, and also `ravi [at] gmail [dot] com`. A number that you call your Aadhaar is hidden even when a digit is missing.

<details>
<summary>The whole list</summary>

<br>

| Group | Examples |
|---|---|
| People | Indian and global names, lower case (`ravi ko bol dena`), initials (`K. Venkatesh`), ALL CAPS, and names on no list, from the sentence around them |
| Contact | E-mail, phone, postal address |
| Indian IDs | Aadhaar, PAN, GSTIN, UPI ID, IFSC, Voter ID, driving licence, vehicle number, ABHA |
| IDs elsewhere | US SSN and ITIN, UK NINO and NHS, national and tax IDs of some twenty other countries, passport, licence plate, vehicle identification number |
| Money | Card numbers, IBAN, account, routing and SWIFT numbers, CVV, PIN, crypto wallets |
| Work and health | Employee, customer, medical-record, insurance and certificate numbers, user names |
| Secrets | OpenAI, Anthropic, AWS, GitHub, Slack and Google keys, JWTs, private keys, passwords, one-time codes |
| Your own list | Anything in `parda add`, with variants like `R. Sharma` and `ravi.sharma` |

</details>

<h2><img src="assets/readme/icons/commands.svg" width="30" align="center" alt="">&nbsp; Everyday commands</h2>

| Command | What it does |
|---|---|
| `parda` | Opens the dashboard: watch it work, change settings |
| `parda protect` / `parda unprotect` | Protects your AI tools / puts every setting back as it was |
| `parda apps` | Shows which AI tools are protected |
| `parda off` / `parda on` | Pauses and resumes |
| `parda run gemini` | Protects one start of any program |
| `parda add "Full Name"` | Always hides this person |
| `parda allow TERM` | Never hides this word |
| `parda update` | Gets the newest version |
| `parda doctor` | Says what is wrong and how to fix it |

Every setting can be changed, too: [all commands](docs/commands.md), [all settings](docs/configuration.md).

<h2><img src="assets/readme/icons/privacy.svg" width="30" align="center" alt="">&nbsp; Privacy, and its limits</h2>

- **Nothing goes to us.** The only traffic is your own AI traffic, already tagged, a model if you ask for one, and a look at GitHub when you run `parda update`.
- **Logs never hold your data**, only kinds, counts and times.
- **No detector is perfect.** In documents it had never seen, 6 to 13 of 100 personal values got through (3 to 8 with the model). Add the people who matter most with `parda add`: those are always hidden.
- **Pictures, PDFs and Office files are not read yet.** They are sent on with a warning, or refused after `parda config set proxy.unscanned_media block`.
- **A website's own page still sees what you type into it.** parda works on what the page then sends.

<h2><img src="assets/readme/icons/open.svg" width="30" align="center" alt="">&nbsp; Open source, all of it</h2>

Every line is here to read, change and share: the program, the rules, the name tables, the training scripts, even the film. You are welcome to help.

| If … | then |
|---|---|
| Something personal got through | [Report it with made-up data](https://github.com/deadhearth01/parda/issues/new?template=pii_leak.yml). This helps the most |
| Something is broken | [Report a bug](https://github.com/deadhearth01/parda/issues/new?template=bug_report.yml) |
| You have an idea or a question | [Suggest a feature](https://github.com/deadhearth01/parda/issues/new?template=feature_request.yml) or [ask in Discussions](https://github.com/deadhearth01/parda/discussions) |
| You want to add an ID of your country | [Contributing](CONTRIBUTING.md) shows how, in three steps |
| You found a security hole | [Security policy](SECURITY.md) |

Everyone follows the [code of conduct](CODE_OF_CONDUCT.md).

**Next up:** the first release with one-line installers · the India-first model as a download · pictures and PDFs · more testing of AI websites on macOS and Windows.

<a id="docs"></a>
<h2><img src="assets/readme/icons/docs.svg" width="30" align="center" alt="">&nbsp; Docs</h2>

| Read | about |
|---|---|
| [How parda works](docs/how-it-works.md) | Detection, tags, restoring, the proxy, AI websites |
| [Using it with agents](docs/agents.md) | Setting up each tool by hand, and other AI services |
| [Commands](docs/commands.md) and [settings](docs/configuration.md) | Everything you can type and change |
| [Clipboard](docs/clipboard.md) | The paste-safe hotkey |
| [The model](docs/model.md) | What the optional model adds, [model card](MODEL_CARD.md), [data card](DATA_CARD.md) |
| [Architecture](docs/architecture.md) | The crates and how they fit together |
| [Questions and answers](docs/faq.md), [changes](CHANGELOG.md) | What people ask, and what is new |

<a id="results"></a>
<h2><img src="assets/readme/icons/results.svg" width="30" align="center" alt="">&nbsp; Test results</h2>

<img src="assets/readme/results.svg" width="100%" alt="0 values leaked in 76 browser chats on 38 mock AI sites. 94% of values hidden in Nemotron-PII, data parda was not tuned on. 0.3 ms for a message without the model on a 4-core cloud machine. 843 tests pass, plus 72,000 generated texts in the stress run.">

**How much it catches.** Two public, labelled data sets that parda was not tuned on: 11,000 documents with 42,000 personal values.

<img src="assets/readme/results-by-kind.svg" width="100%" alt="Share of personal values hidden, Nemotron-PII and Gretel: names 94% and 96%; e-mail, phone, address 97% and 89%; government, health and vehicle IDs 97% and 90%; cards, accounts, CVV, PIN 95% and 93%; logins, keys, staff IDs, devices 85% and 72%; all of these 94% and 87%; all with the optional model 97% and 92%.">

<sub>With the optional model: 900 of the documents. The data: <a href="https://huggingface.co/datasets/nvidia/Nemotron-PII">nvidia/Nemotron-PII</a> and <a href="https://huggingface.co/datasets/gretelai/gretel-pii-masking-en-v1">gretelai/gretel-pii-masking-en-v1</a>, held-out parts. The first version of parda hid 31% and 26% without a model.</sub>

**What was run**

| Test | Size | Result |
|---|---|---|
| Unit and integration tests | 843 on Linux, 840 on macOS, 807 on Windows | All pass |
| Stress: generated texts with numbers, IDs, keys and people on your list | about 72,000 texts | 0 leaks |
| The same with names that are on no list | | 97.3% hidden |
| Real tools through parda, against a mock AI: Claude Code, Codex, Gemini CLI, OpenCode, Qwen Code, Crush, `llm`, SDKs | 16 checks | 0 leaks |
| A real browser on every AI site in the list, played by a mock | 38 sites, 76 chats | 0 leaks |
| Ordinary texts that should stay as they are | 108 texts | 0 changed |

**How fast it is**, on a 4-core cloud machine

| Step | Time |
|---|---|
| One message, without the model | 0.2 to 0.3 ms |
| One message, with the model | 37 to 96 ms, once per new text |
| A coding agent's 500-message conversation | 33 ms the first time, then 3 ms |
| 1 MB of text | 49 ms the first time, then 1 ms |

<details>
<summary>Run them yourself</summary>

<br>

| Command | What it runs |
|---|---|
| `cargo test --workspace` | All tests, with the stress run |
| `scripts/e2e.sh` | The whole program against a mock AI |
| `scripts/e2e-agents.sh` | The real tools you have installed |
| `scripts/e2e-browser.sh` | A real browser |
| `cargo run --release -p parda-engine --example speed` | The times |

The data sets, and every number in detail: [bench/README.md](bench/README.md).

</details>

<a id="license"></a>

---

<p align="center">
  <img src="assets/logo/parda-mark.svg" alt="" width="44"><br>
  Free under <a href="LICENSE-APACHE">Apache-2.0</a> or <a href="LICENSE-MIT">MIT</a>, whichever you prefer.<br>
  <sub>The film is programmed in <a href="https://github.com/anomalyco/blood">Blood</a>: <a href="assets/film">its source</a>. Logos belong to their owners, who have no part in this project.</sub>
</p>
