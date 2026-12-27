# Commands and dashboard

```text
Everyday      parda · parda protect · apps · on · off · run CMD · check TEXT · add NAME · allow TERM
Running it    parda start · stop · restart · status · doctor · logs [-f] · unprotect
              parda update [--check] · uninstall [--data] [--yes]
Text          parda redact | restore | scan [TEXT|-] [--scope S] [--json] · paste-safe
Full control  parda config list | get | set | unset | edit
              parda rules show | edit | add-person NAME | allow TERM
              parda model list | pull ID | use ID | import DIR
              parda vault stats | wipe [--scope S] | reset
              parda service install | uninstall | status
              parda intercept on | off | status · parda ca create | install | uninstall | status
              parda env TOOL | list · parda completions SHELL · parda daemon
```

`parda COMMAND --help` explains each one.

## The dashboard

`parda` opens it; if the daemon is not running it says so and `s` (only `s`) starts
it in the background — the login service if `parda service install` set one up *for the same
PARDA_HOME*, else a detached `parda daemon` for this home. A daemon that runs but does not answer, or
speaks another protocol version, is shown as such (no start key).
`:` or Ctrl-K opens a command palette with every action; `1`–`6` / Tab switch tabs; arrows or `hjkl`,
`g`/`G`, PgUp/PgDn move; `/` filters Live, Rules and Vault; Enter opens details; Esc backs out; `?`
lists every key; the bottom line always shows the keys that work right now. Live pauses with Space and
filters by surface (`f`) and kind (`t`) — kinds and counts only, never values. Settings are edited in
place: switches toggle, choices cycle, numbers and addresses open a validated inline editor. Mouse
works throughout. `NO_COLOR=1` gives a monochrome screen, `PARDA_ASCII=1` plain ASCII borders, and
`parda tui --dump` prints every tab as text.

## Try it on text

```console
$ parda redact "hey my aadhar number is 123456789, call me on +91 98765 43210"
hey my aadhar number is [AADHAAR_1], call me on [PHONE_1]

$ parda scan "Call +91 98765 43210, mail ravi.k@gmail.com, card 4111 1111 1111 1111"
Phone                  5..20    1.00  +91 98765 43210
Email                 27..43    1.00  ravi.k@gmail.com
CreditCard            50..69    1.00  4111 1111 1111 1111

$ parda redact "Ask Priya Sharma" | parda restore -
Ask Priya Sharma
```
