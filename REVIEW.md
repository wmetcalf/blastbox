# Reviewing blastbox

Blastbox runs hostile files in disposable workers and seals what comes out. Worker output is
untrusted; a run that loses evidence quietly is as bad as one that fails.

## How to report

- Give the file, the line and the order of events that makes it fail, and prefer a command that
  shows it. "This could race" without a sequence is not a finding.
- Say what CI cannot see: most host tests use fakes, and sandbox tests skip where nsjail, bwrap,
  gVisor or Firecracker is missing. A skipped test proves nothing.

## Where this project has failed before

Look hardest here. Each has shipped and been fixed.

- **A control that is present but not in force.** A check run by the party it limits (#178), a
  sandbox launched without the profile that admitted it (#177). Ask what happens when the control
  cannot be confirmed: it must refuse, not warn.
- **Evidence lost without a word.** A timeout that discarded output already printed, text that
  could not be serialized ending a run with no result, an artifact skipped. Every loss needs a
  warning in the result.
- **Processes that outlive their owner.** Children in another session survive a process-group
  kill. Check the normal exit as well as the timeout, and never signal a pid already reaped.
- **Two writers of one record.** Claims, warm-base ledgers and slot state have lost updates (#155).
  A terminal job state must not be overwritten, and a job whose input reached a worker is failed,
  never run a second time.
- **Clocks.** A restored snapshot wakes with an old clock: a deadline measured with it expires at
  once. Aging bases and slots must be replaced before a job pays for them (#185).
- **Paths and links.** Worker trees hold symlinks, FIFOs and swapped files. Open without following
  and without blocking, then check what was opened.
- **Network rules that fail open.** A missing route, an empty table or a dead tunnel must leave no
  egress rather than the host's.

## Also worth flagging

- A bug fix without a test that fails when the fix is reverted.
- A change to the contract or the node protocol that an older peer would misread silently.
- A new environment variable without documentation.
