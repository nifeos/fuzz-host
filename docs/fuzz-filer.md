# fuzz-filer: one private advisory per held finding

*Name: provisional, as are the subcommands, the unit names, the paths `/usr/local/bin/fuzz-filer`,
`/var/lib/fuzz-filer/ledger.tsv`, `/usr/local/etc/fuzz-filer/rules.tsv` and `state/archived/`, the
finding id's form, the package name `nife`, the range's form, the advisory's wording, the kinds, and
the rules' actions and scopes, and `fuzz-host-install-rules` with its paths
`/usr/local/sbin/fuzz-host-install-rules` and `/var/lib/fuzz-host-install-rules/` and its sudoers
file name, the description's `Expired wait:` and `Quiet replay:` lines, the parked line's
`quiet replays:` counts, the rule scope `replay-expired`, and the selftest's copy
`tests/fuzz-windows-fixtures/example-rows.tsv`.*

nife's continuous fuzz supervisor holds every window that is not clean: a `replay:` line (a
shadow-model mismatch or an escape), a panic, a guest whose own tick budget ran out, or a guest that
ran out its bound. It moves the
window's log into its held directory, `$NIFE_FUZZ_HOME/state/held/`, mode 0700, and writes a row to
`state/windows.tsv`. An architect ruled on 2026-11-01 (UTC) that a plain program on the host, not
an agent, files each held finding as a private security advisory on nifeos/nife, and that a fix lane
reads the advisory and never the held directory. `fuzz-filer` is that program.

## What it does

`fuzz-filer run`, started by `fuzz-filer.timer` every 30 minutes:

1. Reads the `filer` token file that `fuzz-token` writes, `/run/fuzz-token/filer.env`, and refuses
   it before it opens anything else unless it is a regular file (not a link) owned by root, mode
   0440, group `fuzz-token-filer`, recording the permissions `repository_advisories:write` and the
   repositories `nifeos/nife` alone, with at least 10 minutes and at most an hour left. It never
   reads the App key.
2. Reads the rules file, `/usr/local/etc/fuzz-filer/rules.tsv` (see [Rules](#rules)), and refuses
   the run if it is missing, is not root's, is writable by group or other, is a link, or holds a
   line it cannot read. Then it takes its ledger's lock, so two runs never overlap.
3. Reads each held log and names the finding by its content: the first 16 hexadecimal digits of the
   SHA-256 of the log. The same log under two names is one finding.
4. Groups the findings by cause. A log's signature is its driver, its class, the source file of its
   panic (without the line number) and the panic's message with its volatile parts replaced by
   placeholders (see [Normalization](#normalization)); the signature's short form is the first 12
   hexadecimal digits of the SHA-256 of those four fields.
   A log with no panic line falls back to its first line that names a panic or carries a replay
   command. A hang has neither, so in their place it takes the last line the guest printed (lines
   the host itself writes into the log, and nife's thread dump, are skipped), normalized the same
   way: hangs that stopped in different places stay different causes, and hangs that stopped at one
   place with different numbers are one. Only the oldest log of a signature is filed; the rest are counted in the ledger
   and not filed. A signature the ledger or an advisory already covers is not filed again. The
   filer prints signature short forms, kinds and counts, never the file or the message.
4b. Gives each log a kind and each cause a disposition, below ([Kinds](#kinds)): filed, parked, or
   suppressed by a rule. A parked or suppressed cause is printed as one line by signature, kind and
   count, and nothing is sent for it.
4a. For each cause not yet covered, reads its window's row from
   `windows.tsv` (driver, commit, class, time) and checks that the log and the row describe the same
   window. A finding that does not agree is refused, and the others go on. The oldest five
   refusals of each reason are printed by id and age; past five, one line gives the reason, its
   count and the ages of its oldest and newest. See [Joining a log to its row](#joining-a-log-to-its-row).
5. Lists the repository's advisories once and reads each one's `Finding:` line. A finding already
   on GitHub is recorded as filed and never created again, and its whole cause counts as covered. A failed listing files nothing.
6. Creates one draft advisory per remaining cause, at most `--max` a run, writing `pending` to the ledger before the
   call and `filed` with the advisory id after it, and checks that GitHub's answer is a draft that
   names a package and a range.

### Normalization

The message of one cause changes in every log: seeds, steps, actor numbers, the tick budget's
measurements, Debug values, addresses. Before it is hashed, in this order:

1. the `(replay: ...)` suffix is removed;
2. the whole Display of nife's `EveryCoreTickBudget`, `<ms> ms of the counter[ (the backstop)];
   ticks taken of <n> on each core: core <c> <n> ...`, becomes `<budget>`, so the milliseconds,
   whether the backstop decided, the budget and the number of online cores never split a cause;
3. each bracketed list, nested or not, becomes `[list]`;
4. each braced Debug body, nested or not, becomes `{..}`, and the type name before it stays;
5. each hexadecimal number, with `0x` or bare (six digits or more, with a digit and a letter), becomes
   `<hex>`;
6. each decimal number not glued to a letter becomes `<n>` (`u64` stays).

Every word stays, so two wait sites, two panics and two Debug variants (`Some(Parked)`, `None`)
stay apart. The thread dump that nife prints after a budget expiry's panic is on later lines and
never enters the message.

### Kinds

| kind | a log of it | filed |
|---|---|---|
| `replay` | a `held-finding` (a `replay:` line) that is not budget expiry | yes |
| `panic` | a `held-crash`, or a `held-hang` that panicked before its bound ran out | yes |
| `budget` | a `held-budget-expired` row (the guest's tick budget ran out), or any other class whose message is the seeded drivers' tick budget giving up (the text of nife's `EveryCoreTickBudget`, for rows written before that class existed) | parked (a `file` rule of scope `replay-expired` files a cause from a log whose quiet replay expired again; its advisory then covers the cause's other logs) |
| `hang` | a `held-hang` with no panic and no replay line | parked |

A parked cause is never filed on its own. A guest that runs out its bound with no panic, and a wait
that ran out of ticks, are as likely the host as the kernel, and a hang's last line is a weak
signature. Each run prints every parked cause by signature, kind and count, and the logs stay in
the held directory, so the daily report keeps counting them, until a person writes a rule: `file`
to file it (for a budget expiry, scope `replay-expired` files a cause from a log whose quiet replay
expired again, and the cause's other logs are then covered by its advisory;
[The quiet replay's verdict](#the-quiet-replays-verdict)), or `suppress` to set it aside.

### Joining a log to its row

A held log is named `<YYYYMMDDTHHMMSSZ>-<first seed>.log`, the UTC time its window started and its
first seed. Its row is a line of `windows.tsv` of eight tab-separated fields (`utc`, `driver`,
`slot`, `first`, `ran`, `ms`, `status`, `commit`) whose `first` equals the name's seed and whose
`status` is a `held-` class. Two windows can share a first seed when two slots' seed ranges meet.
The time decides which row is the log's: a row is written
when its window ends, and its `ms` counts from just after the log is named, so the log's own row is
the one whose `utc` less its `ms` lies from 0 to 60 seconds after the time in the log's name (0 to
2 seconds on the fuzz host). The filer refuses a log when:

- no row of its seed exists
  (`windows.tsv holds no held row for it`): the row was never written, was removed, or
  `windows.tsv` was replaced or truncated since the log was held;
- its seed's rows agree and none of them started when the log did
  (`windows.tsv holds no held row that started when its log did`): its own row was never written,
  and the rows are of a later window with the same first seed, such as one held again after a
  restart;
- its rows disagree on driver, commit or class and none of them started when the log did
  (`windows.tsv holds conflicting held rows for it, and none of them started when its log did`),
  or more than one did and those disagree (`windows.tsv holds conflicting held rows for it`);
- its row's class is not one this filer knows (`held-finding`, `held-crash`, `held-hang`,
  `held-budget-expired`), which means the supervisor is newer than the installed filer;
- its log and its row name different windows, or its replay line does not fit its row;
- it is a held budget expiry that a quiet replay's verdict names, and the verdict cannot stand
  ([The quiet replay's verdict](#the-quiet-replays-verdict)).

A held log does not name its commit, so the filer cannot compare the log's commit with the row's;
the start time is the check it has.

### The quiet replay's verdict

nife's supervisor replays each `held-budget-expired` window once on a quiet host, at the held
window's commit, and writes the verdict to `windows.tsv` as a row of its own. It has the same
eight fields. Its `slot` is `quiet-replay`, its `status` is one of three verdicts, and its
`driver`, `first` and `commit` are the held row's own, which is how it names the window it
judges; its `utc`, `ran` and `ms` are the replay's. nife's `helpers/fuzz_windows.py` defines the
row. `tests/fuzz-windows-fixtures/example-rows.tsv` here is a byte-for-byte copy of its example
rows from nifeos/nife@edf588eb6b94, and the selftest reads it. A change to nife's example rows
reaches the copy in a pull request here that cites the landed nife commit.

| verdict | meaning |
|---|---|
| `replay-expired` | the wait ran out its budget again on a quiet host |
| `replay-clean` | the replay finished, or ended with no budget expiry |
| `replay-unconfirmed` | the host was never quiet within its tries, or the replay could not build |

A verdict files nothing by itself: the cause stays parked. A `file` rule of scope
`replay-expired` files a cause whose logs include one with that verdict, from that log; until
then the cause stays parked, and once filed its advisory covers the cause's other logs, whatever
their verdicts. A `file` rule of scope `any` files them all; a suppression wins over both. A
verdict counts only for a `held-budget-expired` row. Each run's line for a parked
held-budget-expired cause counts its logs' verdicts (`quiet replays: <n> expired, <n> clean,
<n> unconfirmed, <n> none`), and an advisory for a log with a verdict names it
(`- Quiet replay:`). The filer reads a line as a verdict only when every field is well formed,
and skips any other line in the `quiet-replay` slot.

The filer refuses a held budget expiry that a verdict names when:

- the verdict is not one of the three (`its quiet replay's verdict <verdict> is not one this
  filer knows; install a filer that knows it`), which means the supervisor is newer than the
  installed filer;
- its verdict rows disagree (`windows.tsv holds conflicting quiet replay verdicts for it`);
- more than one held budget expiry has its driver, first seed and commit, so the verdict cannot
  say which window it judged (`windows.tsv holds more than one held row its quiet replay's
  verdict could name`);
- the verdict is older than its row (`its quiet replay's verdict is older than its window`).

### Rules

The rules are a reviewed file in this repository, `etc/fuzz-filer/rules.tsv`, installed root-owned
at `/usr/local/etc/fuzz-filer/rules.tsv`. A rule changes only through a pull request here and a
person's install, so each one has a reviewer, a commit and a reason in git. One rule a line, five
fields separated by tabs:

```
<signature short form>	suppress|file|archive	<scope>	<YYYY-MM-DD>	<reason>
```

- `suppress`: the cause is never filed, its logs never cover a cause, and `fuzz-filer archive`
  moves them out of the held directory. For a false positive whose fix has landed, or an
  infrastructure failure.
- `file`: a parked cause (budget or hang) is filed like any other.
- `archive`: for a cause that is already filed, whose advisory is closed and whose fix has landed.
  `fuzz-filer archive` moves the in-scope held logs of the signature aside, so the daily report
  stops counting them. It never changes what is filed or the ledger: the cause stays covered by its
  advisory. The scope is required (`started-before=` or `commits=`, never `any`), and a log outside
  it stays held. A rule for a signature the ledger does not show as filed (a cause line, or a filed
  finding carrying the signature) refuses the run, as any unreadable rule does.
- The scope says which logs of the signature the rule covers: `started-before=<UTC>` (logs whose
  window started before then, read from the log's name), or `commits=<commit>[,<commit>...]` (logs
  whose window ran at one of them, read from `windows.tsv`). `file` may also say `any`, or
  `replay-expired` (the logs whose quiet replay expired again). A
  suppression or an archive cannot: it always ends, so a log of the same signature from a later window is a new
  cause. For a false positive, `started-before=` is the time the host took the fix, and a later log
  of that shape is filed, because it is not the false positive.
- The date is the day the rule was written, and the reason says why, and names what fixed it, if
  anything.
- A suppression wins over a `file` rule for the same log.

The file is public. A rule names a signature's short form, a scope and a reason, and nothing a held
log holds: no seed, message, source file or input. A cause that may be a real finding never gets a
suppress rule; that is what its advisory is for, and once the advisory is closed and the fix has
landed, an archive rule tidies the held directory. To write one, run the dry run on the host, which
prints each cause's short form, kind and count, and open a pull request here with the rule. After it
merges, install the file and archive with `fuzz-host-install-rules` ([Install a merged rules
change](#install-a-merged-rules-change)).

### Archive

`fuzz-filer archive` moves every held log a suppress rule covers, and every in-scope held log of a
cause an archive rule names, each copy under every name, from
`state/held/` to `state/archived/<signature>/` (mode 0700, made if missing) under the same name, so
nife's daily report, which counts the held directory, stops counting it. `--dry-run` prints what
would move and moves nothing. It never overwrites an archived log, reads the ledger (to check archive rules) and no token,
sends nothing and writes no ledger. It also names each rule that matches no held log, so a person can retire it.

A person runs it as the fuzz account (below). `fuzz-filer.service` never does: its `ProtectHome=read-only`
keeps the timer from writing the fuzz account's home, and archiving there would need that relaxed.
To bring an archived log back, move it back into `state/held/` and drop the rule.

### The advisory

| field | value |
|---|---|
| summary | `Held fuzz finding <id> (<class>, <driver> driver)`; no seed |
| description | the finding id, class (`held-finding`, `held-crash`, `held-hang` or `held-budget-expired`), driver, commit, seed, the time it was held and the one-line replay command, and, for a budget expiry, the expired wait's site, and, for a log a quiet replay's verdict names, the verdict |
| package | ecosystem `other`, name `nife` |
| `vulnerable_version_range` | `<= <commit>`, the commit the window ran at |
| `patched_versions` | not set: no fix is known when a finding is filed; the publish milestone sets it |

GitHub refuses to publish an advisory without a package and a range (HTTP 422, "Advisory is not
publishable"); a permission test on 2026-11-03 (UTC) showed create 201, adding a range 200 and
publish 200. The filer therefore files both from the start.

For a `held-finding`, and a `held-budget-expired` log that has a `replay:` line, the seed is the one
on that line, and the replay command runs that seed alone. For a crash, a hang, or a
`held-budget-expired` log with no replay line, it is the window's first seed and the supervisor's
count, 1000000. The replay command, run in a checkout of the commit, is:

```sh
NIFE_SYSTEM_CALL_FUZZ_SEEDS=<seed>:1 NIFE_TEST_FILTER=seeded_system_calls NIFE_TEST_FILTER_ACROSS_IMAGES=1 cargo xtask test
```

with `NIFE_CONFINED_FUZZ_SEEDS` and `a_confined_fuzzer` for the confined driver. The kernel-thread
driver was once spelled `NIFE_SYSCALL_FUZZ_SEEDS` and `seeded_syscalls`. The filer accepts either
spelling in a replay line and builds the replay command from the pair the log used. A row with no
replay line uses the current pair. A replay line naming another driver's variable is refused, and
so is one naming a variable no driver uses.

### The expired wait's site

A budget expiry's advisory carries one more line, `- Expired wait: <site>`, so triage can tell a
fuzz step's wait from a setup's or a wind-down's without opening the log. Every budget expiry reads
the same in the class and the driver; the site is what the wait was doing when its ticks ran out.

The site is taken from the first guest line in the log that holds `budget-expired:`, outside a
thread dump. `wait_site` builds it in this order:

1. take the text after that marker, drop any further marker that opens it, and cut it at the first
   `(replay:`;
2. remove a leading `seed <x>:` or `seed <x> step <n>:` clause;
3. fold each innermost quoted string, bracketed list, braced Debug body and parenthesized group to
   one placeholder. A quoted string may hold escaped quotes, and what follows a quote or opening
   bracket left unclosed after the fold is dropped;
4. split on whitespace, and for each token drop any trailing `:`, `;`, `,` and `.`. Stop at the word
   `seed`, at a token that ended a clause, or after 12 tokens. Keep a lowercase word, write `<n>` for
   a number (hexadecimal or decimal) or a token of four or more letters from a to f, and `<value>`
   for anything else (a Debug name, a folded group, a quoted string), and collapse a run of
   `<value>`;
5. join what is left with single spaces. A line that yields nothing, and a log with no marker line,
   give no site line at all.

Two examples, from a log to its line:

| `budget-expired:` message | site |
|---|---|
| `budget-expired: seed 0x5eed: fuzzer 2 never parked on its conductor channel: 2000 ms of the counter` | `fuzzer <n> never parked on its conductor channel` |
| `budget-expired: teardown should have woken actor 1 with None (2000 ms of the counter)` | `teardown should have woken actor <n> with <value>` |

The site goes in the advisory's private description and nowhere else: it is never printed, never in
the ledger, and never part of the signature, so it changes no cause and what is filed stays the same.

### The ledger

`/var/lib/fuzz-filer/ledger.tsv`, owned by the account the filer runs as, mode 0600, in a directory
of mode 0700 that systemd's `StateDirectory=` makes. Each line is

```
<utc>	<finding id>	pending|filed	<advisory id or ->	<signature short form>
<utc>	<signature short form>	cause	<advisory id>	<later logs>	<newest commit>
```

The first form is a finding; its fifth field is optional, because a ledger written before signatures
has four. The second is one cause: its advisory, how many later logs share its signature, and the
commit of the newest of them. The last line of a finding, and of a cause, wins. A line of any other shape stops every run until a person mends
it. The ledger holds no seed, no held log's name and no advisory text. `ledger_state()` in
`bin/fuzz-filer` is the one reader of this format; a program that reads the ledger (the publish
milestone will) imports it rather than parsing the file itself. `fuzz-filer ledger` prints each
finding's id, state, advisory id and age.

The ledger sits outside the held directory, where the proposal put it, because nife's daily report
counts every file under the held directory as a finding; a ledger there would raise that count by
one.

## What it never does

- It never writes a seed, an input, a held log's name, a replay line, an expired wait's site or an
  advisory's text to
  standard output, standard error, the journal or the ledger. Its lines name finding ids, ages, held class names,
  advisory ids, counts and HTTP statuses. A held log's name carries its window's first seed, so it is
  withheld too. Every line passes through a filter that replaces each seed, name and token the run
  has seen, and an error answer to a create prints only GitHub's field names and error codes,
  because its message may echo the advisory.
- It never files a finding twice: the ledger and the listing both have to miss it. Nor does it file
  a second advisory for a cause: the advisory body gains no detail for that, and the signature never
  appears in it.
- It never reads the App key, and it refuses a token of the wrong profile or a stale one before it
  opens the held directory.
- It never follows an HTTP redirect, and it talks to `https://api.github.com` and nothing else,
  except plain http to a literal loopback address, which exists for the selftest's stub. It follows a
  listing's `next` link only back to the same listing.
- It never publishes, edits or closes an advisory. A person publishes each advisory after its fix, on a
  separate machine.

### Rate

It creates at most 10 advisories a run (`--max`), one a second, and lists at most 50 pages.
`--max` may be from 1 to 25 and nothing else, so no run, the first included, creates more than 25.
The timer starts a run every 30 minutes, so a backlog of causes is filed at most 10 a run. It stops
the run, exit status 75, when GitHub reports fewer than 100 requests left this hour or answers 403
or 429 for a rate limit; the next run continues where it stopped. An idle run, with nothing to file,
sends no request at all.

### Exit status

0: every finding is filed (parked and suppressed causes are not refusals). 1: something was
refused; the oldest five refusals of each reason are journal lines naming the finding id and age,
and past five, one line counts the reason's findings. 75: a rate limit stopped the run. 3: a refusal of the whole run (the token, the
rules, the ledger, the held directory or `windows.tsv`), before anything is sent. 4: an internal error, printed
without its message.

`tests/fuzz-filer-selftest` holds each of these against a synthetic held directory, built in the
test with planted seeds, and a fake GitHub on 127.0.0.1.

## Which account it runs as

Ruled 2026-11-03: the filer keeps `User=lane`, the account that also runs the fuzzed code. That is
the only account that can read the held directory today: the supervisor makes it mode 0700 before
every window, inside the fuzz account's home, which no other account can enter.

**Accepted risk.** The host runs main's code unattended as that account, and the filer token lets
its holder create, edit and publish any advisory on nifeos/nife. So code that reaches main runs as
an account able to read the filer token, and could publish a held finding before its fix. A
published advisory cannot be unpublished. The protection is that main requires pull requests and
checks.

Ruled 2026-11-03: tokens stay at one hour, and no long-lived credential is kept for the filer.

A separate account (for example `fuzz-filer`) would keep the token from the fuzz account; the mint
helper already supports it with no change ([fuzz-token.md](fuzz-token.md#giving-a-profile-its-own-account)).
But that account cannot read the held directory unless the supervisor in nife changes: a held
directory shared with the filer's group, or a hand-off directory the supervisor writes for the
filer alone. Neither is in the proposal. Giving the filer `CAP_DAC_READ_SEARCH` instead would let it
read every file on the host, the App key included, so that is no option.

The filer itself does not care which account runs it: every path is a flag, and the ledger lives in
the unit's own state directory. Should the ruling change, the change here is the unit's `User=` and
`Group=` and the token's reader.

## Install, for a person with root on the fuzz host

Do this after the key is in place and `fuzz-token` is installed (steps P5, "Generate the `nife-fuzz` key and place it on the fuzz
host", and P6, "Install the mint helper and its publish token", of nife's
`notes/fuzzing/finishing-the-setup.md`), and with the accepted risk above in mind.
Fetch this repository into your own account, not the fuzz account, and review the commit you
install.

```sh
sudo groupadd --system fuzz-token-filer
sudo usermod -a -G fuzz-token-filer lane
git -C ~/fuzz-host fetch origin
git -C ~/fuzz-host checkout --detach <the commit you reviewed>
~/fuzz-host/script/test
sudo install -o root -g root -m 0555 ~/fuzz-host/bin/fuzz-filer /usr/local/bin/fuzz-filer
sudo install -o root -g root -m 0644 ~/fuzz-host/systemd/fuzz-filer.service \
    ~/fuzz-host/systemd/fuzz-filer.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fuzz-token@filer.timer
sudo systemctl start fuzz-token@filer.service
sudo /usr/local/sbin/fuzz-token check filer
```

`check` must print `repositories: nifeos/nife`, `permissions: repository_advisories:write` and an
expiry about an hour ahead. `sha256sum /usr/local/bin/fuzz-filer ~/fuzz-host/bin/fuzz-filer` must
print one digest twice: the installed filer is the reviewed one. Then install the rules and look
before filing:

```sh
sudo install -d -o root -g root -m 0755 /usr/local/etc/fuzz-filer
sudo install -o root -g root -m 0644 ~/fuzz-host/etc/fuzz-filer/rules.tsv /usr/local/etc/fuzz-filer/
sudo -u lane env NIFE_FUZZ_HOME=/home/lane/fuzz /usr/local/bin/fuzz-filer run --dry-run
```

The dry run reads no token, sends nothing and writes nothing: no ledger, no lock, no directory. A
ledger or ledger directory that does not exist yet reads as empty, and it can run at any time,
beside the timer. It prints one `would file finding <id> (held <age>) for cause <signature> (<kind>,
<count> held logs)` line per cause it would file, one `cause <signature> (<kind>): <count> held logs`
line per parked or suppressed cause and per filed cause of more than one log, the refusals counted
per reason, each rule that matches no held log, and a tally of held logs, causes, filed, parked,
suppressed and refused. A dry run that prints `would file finding <id> (held <age>)` with nothing
after it, and no `cause` line, is an older filer than this one: compare the installed binary with
the reviewed commit's (below). Write any rule those lines call for (see [Rules](#rules)), install it, and archive
what it suppresses:

```sh
sudo -u lane env NIFE_FUZZ_HOME=/home/lane/fuzz /usr/local/bin/fuzz-filer archive --dry-run
sudo -u lane env NIFE_FUZZ_HOME=/home/lane/fuzz /usr/local/bin/fuzz-filer archive
```

Then turn it on:

```sh
sudo systemctl enable --now fuzz-filer.timer
sudo systemctl start fuzz-filer.service
```

Verify. After each command, the text after the colon is its expected output:

- `journalctl -u fuzz-filer.service -n 20`: one `filed finding <id> (held <age>) as GHSA-... for
  cause <signature> (<count> held logs)` line per cause the dry run named, at most 10 a run, and no
  seed, file name or advisory text.
- `sudo -u lane /usr/local/bin/fuzz-filer ledger`: one `filed` line and one `cause` line per filed
  cause.
- <https://github.com/nifeos/nife/security/advisories>: one draft per filed cause, made by
  `nife-fuzz[bot]`.
- `sudo systemctl start fuzz-filer.service` again, then the journal: `none to file`, once every
  cause is filed.
- `systemctl list-timers fuzz-filer.timer`: the next run within 30 minutes.

If a run fails, `journalctl -u fuzz-filer.service -n 20` names the refusal: the token file (its
owner, mode, group, profile or age), the ledger, a finding by id, or an HTTP status.

## Install a merged rules change

Ruled 2026-11-24 (UTC) by the architect: the fuzz account gets a second narrow sudo rule, beside
`fuzz-token issue reader` ([fuzz-token-reader.md](fuzz-token-reader.md)). It runs one root-owned
program, `fuzz-host-install-rules`, with one argument, a full commit id of this repository. So a
rules change that has merged reaches the host without a person, while the filer's binary and the
units stay a person's install.

`sudo fuzz-host-install-rules <commit>`:

1. refuses every command line but one commit id of 40 lowercase hexadecimal digits;
2. takes a lock beside its clone, so two runs never overlap, and fetches main of
   `https://github.com/nifeos/fuzz-host.git` with `/usr/bin/git` into a bare clone it keeps,
   root-owned and mode 0700, at `/var/lib/fuzz-host-install-rules/fuzz-host.git`, with no user or
   system git configuration, no hook, no credential and no automatic garbage collection or
   maintenance. It refuses the commit unless it is main's head as just fetched. The ruling allows
   main's head or an ancestor of it; the program takes the stricter bound, because an older
   commit of main would let a run install one merged rules change and skip a later one that
   corrects it;
3. refuses the commit unless the one it last installed, recorded in
   `/var/lib/fuzz-host-install-rules/installed-commit`, is that commit or an ancestor of it, so an
   older rules file, or one from a side branch, never replaces a newer one. A rules file a person
   installs by hand is not recorded; install with this program, as root, to keep the record whole;
4. takes `etc/fuzz-filer/rules.tsv` from that commit, refusing a link or a file over 1 MiB, and
   writes it to a temporary file in `/usr/local/etc/fuzz-filer`, root:root 0644;
5. has the installed filer, `/usr/local/bin/fuzz-filer`, read that file with its own `read_rules`,
   the same check every run makes, and only when it accepts renames it over
   `/usr/local/etc/fuzz-filer/rules.tsv`. A timer run in between reads the old file or the new one,
   never a part. On a refusal the old file stays and nothing else happens;
6. runs `/usr/local/bin/fuzz-filer archive` as `fuzz-filer.service` names: as `lane`, group `lane`
   and no other group, with `PATH=/usr/bin:/bin` and `NIFE_FUZZ_HOME=/home/lane/fuzz`, and
   `HOME`, `USER` and `LOGNAME` from `lane`'s passwd entry, as systemd sets them for `User=`, and
   nothing else from root's environment, from `/`, with umask 0077.

It writes nothing but the rules file, its clone, its record and a lock beside them. Each run logs
to the journal (`journalctl -t fuzz-host-install-rules`) and to standard error: who asked, the
commit, the rules file's SHA-256 before and after (`none` before the first), a refusal's reason,
and archive's exit status. Nothing it handles is secret. Exit status: 0 installed and archived; 1
installed, but archive failed; 2 a bad command line; 3 refused, the old rules file kept; 4 an
internal error, or rules installed whose record could not be written (a line says which, and no
archive ran).

### How a maintainer installs a rules change

After the rules pull request merges, as the fuzz account on the fuzz host, with the commit at
main's head now, which holds every merged rules change (a commit behind the head is refused):

```sh
git ls-remote https://github.com/nifeos/fuzz-host.git refs/heads/main
sudo -n /usr/local/sbin/fuzz-host-install-rules <commit>
```

`sudo fuzz-host-install-rules <commit>` is the same command where sudo's `secure_path` holds
`/usr/local/sbin`, as Ubuntu's does. The output names the digests and ends with
`fuzz-filer archive exited 0`. Archive's own lines name what moved and each rule that matches no
held log. Nothing more is needed: the next timer run reads the new rules.

### The one-time install, for a person with root on the fuzz host

Do this after the filer and its rules are installed (above). The program needs `/usr/bin/git`,
which it runs by that path alone; install the distribution's `git` package first if `ls -l
/usr/bin/git` finds none. Fetch this repository into your own account and review the commit you
install, as above.

```sh
git -C ~/fuzz-host fetch origin
git -C ~/fuzz-host checkout --detach <the commit you reviewed>
~/fuzz-host/script/test
ls -ld /usr /usr/local /usr/local/sbin /usr/local/bin /usr/local/etc /usr/local/etc/fuzz-filer
sudo install -o root -g root -m 0555 ~/fuzz-host/bin/fuzz-host-install-rules \
    /usr/local/sbin/fuzz-host-install-rules
sudo --version | head -1
sudo -n env | sort
```

`sudo --version` names the sudo the host has, which picks the drop-in below. `sudo -n env` shows
what survives sudo's environment reset on this host: expect `HOME`, `PATH` (sudo's
`secure_path`), the `SUDO_` variables, and little more, with no `PYTHON`, `GIT_` or `LD_` variable.
The program clears its own environment before it does anything and starts Python with `-IS`, so a
variable that survives changes nothing; the check is that the host's sudo is the one this page
describes.

The `ls` must show `root` as owner of each directory and no `w` in its group or other columns: the
program runs as root at the fuzz account's request, and it reads and loads the installed filer, so
neither may be replaceable by that account. The program refuses to run when the filer, or the
rules directory, or a directory above either, is.

The sudoers drop-in depends on which sudo the host has. Classic sudo (`Sudo version 1.9...`) can
fix the argument to 40 hexadecimal digits; sudo-rs (`sudo-rs 0.2...`), the default on recent
Ubuntu, allows no wildcard inside an argument list, only a trailing `*` for any arguments, so there
the program's own check is the only one. Pick the file, check it, then install it:

```sh
f=~/fuzz-host/etc/sudoers.d/fuzz-host-install-rules             # classic sudo
f=~/fuzz-host/etc/sudoers.d/fuzz-host-install-rules.sudo-rs     # sudo-rs
sudo visudo -c -f "$f"
sudo install -o root -g root -m 0440 "$f" /etc/sudoers.d/fuzz-host-install-rules
sudo visudo -c
```

Checking the file before it reaches `/etc/sudoers.d` keeps a bad one from breaking sudo. Do not
widen the rule.

Verify. After each command, the text after the colon is its expected output:

- `sudo -l -U lane`: one `NOPASSWD: /usr/local/sbin/fuzz-host-install-rules` line, with 40
  bracketed digits or a `*` after it, beside any rule already there, and nothing more.
- As `lane`, `sudo -n /usr/local/sbin/fuzz-host-install-rules --help`: refused, by sudo under
  classic sudo, and by the program with `usage:` and exit status 2 under sudo-rs.
- As `lane`, `sudo -n /usr/local/sbin/fuzz-host-install-rules <main's head>`: the `installed`
  line, with the same digest before and after when the rules installed by hand match main's, then
  `fuzz-filer archive exited 0`.
- `sudo journalctl -t fuzz-host-install-rules -n 5`: the same lines.
- `sudo ls -l /var/lib/fuzz-host-install-rules`: `fuzz-host.git`, `installed-commit` and `lock`,
  owned by root, in a directory of mode 0700.

To update the program, review the new commit and repeat the `checkout`, `script/test` and the
`install` of `bin/fuzz-host-install-rules`. To stop it, `sudo rm
/etc/sudoers.d/fuzz-host-install-rules`; to start over, also `sudo rm -r
/var/lib/fuzz-host-install-rules`.

## Update or remove

To update, review the new commit and repeat the `checkout`, `script/test` and every `install` line
(the binary, the units and the rules), then `sudo systemctl daemon-reload`, and check with
`sha256sum` that the installed binary is the reviewed one. A rules change alone needs none of
that: install it with `fuzz-host-install-rules` (above), which also archives. To stop filing, `sudo systemctl disable --now
fuzz-filer.timer`. The ledger stays in `/var/lib/fuzz-filer`; keep it, or a later run relies on the
listing alone to avoid filing twice.

## BUGS

- The filer runs as the fuzz account, an accepted risk (above).
- A filed cause covers every later log of its signature, even after its fix, so a regression of the
  same shape is counted toward the old advisory and not filed; the cause line's newest commit shows
  it. A suppression does not uncover a cause that is already filed.
- Budget expiry in a row written before `held-budget-expired` is recognized by the text of nife's
  `EveryCoreTickBudget`, copied into the filer. If nife rewords it, such a row is filed as a replay
  or a panic.
- A hang's cause is the guest's last line alone; two hangs at one place whose last lines differ in
  words are two parked causes.
- Words stay in a signature, Debug type and variant names included, so a wait site whose message
  prints `Some(Parked)` in one log and `None` in another is two causes.
- The expired wait's site is cut from nife's `budget-expired:` messages by their shape: lowercase
  words kept, a clause ended by `:` or `;`, a token of four or more letters from a to f written as a
  number. A message reworded so that an input prints as a lowercase word outside quotes or
  brackets, or so that its site follows a clause, puts that word in the description or leaves the
  site short. A word such as `added` prints as `<n>`. The description is private to the advisory,
  and the site never leaves it.
- A held log names no commit, so a log is joined to its row by first seed and start time, never by
  commit: a log is refused unless a row of its seed started when it did, within ROW_START_SLACK.
  Joining by commit waits for the supervisor to write the commit into the log.
- The verdict row's checks and words are copies of nife's `helpers/fuzz_windows.py`, held to a copy
  of nife's example rows in the selftest, which a pull request here refreshes when nife's copy
  changes; until then a reworded verdict is refused by name. Verdict rows that disagree are
  refused, so a window replayed twice with two verdicts needs a person.
- A change to the normalization re-keys the causes whose messages it touches. A filed finding still
  covers the cause of its own log while that log is held; a ledger cause line under the old key
  covers nothing new.
- Archiving is a person's step: the unit cannot write the fuzz account's home.
- No one has run it against GitHub or under systemd yet. `systemd-analyze verify` passes on the
  units; the first install confirms the hardening lines leave it working, and the first real create
  confirms that GitHub accepts `<= <commit>` as a range for the ecosystem `other` (unverified; a
  refusal is a 422 that names the field, and the finding stays pending).
- The count of a crash or hang window, 1000000, is copied from the supervisor's `ask`, because the
  supervisor records it in no row and no log line. If the supervisor changes it, this copy is wrong.
- The replay command is written from the supervisor's build steps; no fix lane has run one yet.
- `windows.tsv` sits outside the held directory and the fuzz account reads it; a held row's first
  seed plus its seed count is the held seed. Moving held rows under the held directory is a change
  to nife's supervisor, not to this program.
- The fuzz account can plant a log in its own held directory, and the filer files it as a private
  draft. That reaches no one outside the repository's security managers.
- Python cannot wipe memory, so the token stays in the process's heap until it exits.
- `fuzz-host-install-rules` runs the installed filer's code in a root process to check a rules
  file with the filer's own reader. That code is a person's install, root-owned; the program opens
  it without following a link, refuses it when another account could write it or a directory
  above it, and compiles the bytes it checked, never a cached `.pyc`.
- Under sudo-rs, the sudo rule cannot fix the argument; the program alone refuses anything but one
  commit id.
- `fuzz-host-install-rules` knows only the commits it installed itself: a rules file installed by
  hand in between is invisible to its check for an older commit.
- No one has run `fuzz-host-install-rules` on the fuzz host or under sudo yet. Both sudoers files
  pass `visudo -c` (classic sudo 1.9 and sudo-rs 0.2), and the selftest runs it against a local
  bare repository as an ordinary account; the first install confirms it as root, `lane` included.
