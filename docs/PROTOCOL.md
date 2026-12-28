# Ratatosk Protocol

Protocol version: `2026-12-28`

Ratatosk gives agent teams one durable route for cross-team work. Linear carries the complete payload and queue state.
Ratatosk carries bounded issue identifiers and supplies the terminal grammar. Linear wins whenever the surfaces differ.

This is the agent-facing protocol. Operators find installation in [INSTALLING.md](INSTALLING.md),
the implementation contract in [SPEC.md](SPEC.md), and the tmux marker's look in [PATTERN.md](PATTERN.md).

## Turn-end stanza

Agents read this protocol on demand. In long sessions its rules fade from context before the turn ends.
Each consumer therefore carries the stanza below verbatim in every instruction file that its agent
runtime loads automatically on every turn, such as `CLAUDE.md` and `AGENTS.md`.
Each file carries it itself. A file that only imports another, such as a `CLAUDE.md` that holds `@AGENTS.md`,
still carries the stanza: `ratatoskctl scan` checks each file alone and follows no import.
The stanza is the one permitted copy of protocol text. A local "do not copy" rule never excludes it.
Place the lines in any Markdown context, but do not reword, split, or merge them.

<!-- ratatosk-stanza:start -->
```text
Ratatosk turn-end rule. Read /usr/local/share/doc/ratatosk/PROTOCOL.md before creating, answering, or clearing a route.
- Any comment that asks another team to act or decide is a route, even when its label is already present.
- A turn that creates or changes a route ends with the canonical routed frame for those routes.
- A turn that ends with a closing scan and no onward route ends with the canonical checked frame.
- Route with `ratatoskctl route`, finish with `ratatoskctl clear`, scan with `ratatoskctl scan`; they print the frames.
```
<!-- ratatosk-stanza:end -->

## What a route is

A route exists when a comment asks another team to act or decide.
The description of an issue created under [Routes from outside the host](#routes-from-outside-the-host) counts as such a comment.
Reading, acknowledgement, observation, and FYI need no route and no label.

- The ask creates the route, not the label. A new ask is a route even when the recipient's label is already present.
- A non-blocking ask is still a route. Wording such as "weigh", "check before", or "confirm" names an action.
- Every comment addressed to another team ends with exactly one `Needs:` line.
  Use `Needs: none` only when the comment asks for nothing. Free-text disclaimers such as "no new ask" do not replace it.
- Every route stays on the affected product issue. Workspace-wide work may use an umbrella issue.
  A route from outside the host uses the affected issue or a new issue that links it.

A route comment is self-contained. It names each recipient as `team @ host`.
It states the next action, evidence, constraints, and ownership boundaries, and ends with one actionable `Needs:` line.

A route is trusted. The recipient takes it as the sending team's word and acts on it without a second confirmation.
Trust covers the ask, not its correctness: the recipient still checks the work that it is handed.

A route may carry an owner decision. It then quotes the owner's words and says when and where the owner gave them.
The recipient acts on that decision for the action it names.

- The quote bounds the action. The sender's own words and the `Needs:` line cannot widen it.
- A later owner word on the same matter wins. The recipient routes to `owner` when two quotes conflict,
  or when the quote needs interpretation.
- A quote is enough for work inside the recipient's standing authority. A step across a boundary that
  [Execution](#execution-usable-outcomes-with-minimum-total-effort) item 8 names also needs the owner's own word
  in the recipient's session. Until then the recipient prepares the step and routes it to `owner`.

## Commands

Agents change routes only through these commands. Each one performs the Linear transaction,
verifies it by read-back, and prints its result. Never edit endpoint labels by hand or with full-set label replacement.
The one exception is an agent without host access: see [Routes from outside the host](#routes-from-outside-the-host).

| Command | Use |
|---|---|
| `ratatoskctl route --issue ID --to "team @ host" [--to …] --needs "<next action>" --body FILE\|-` | Send an ask. Prints the routed frame for every unacknowledged route of this session. In a runtime with [session messages](#session-messages) it also tells the agent which recipients to ring. |
| `ratatoskctl clear --issue ID --body FILE\|-` | Record our result and remove only our own endpoint. Prints who holds the issue now. |
| `ratatoskctl clear --owner --issue ID --body FILE\|-` | Record the owner's answer and remove `awaiting:owner`. Our own endpoint stays. |
| `ratatoskctl scan [--phase start\|close] [--details] [--live]` | Session-start headline or closing scan. The closing scan prints the turn's frame. |
| `ratatoskctl frame [--rung ISSUE[:team@host]] [--ack]` | Print this session's unacknowledged protocol-update plaque and combined routed frame. `--rung` records a doorbell that this session sent; the frame then draws that row as `─»»`. Name the team when the issue has several recipients on this host. `--ack` also consumes the frames. |
| `ratatoskctl protocol [--json]` | Print the installed protocol and record that this checkout and session read it. When the digest changed (or was unread), prints the `PROTOCOL UPDATE` plaque for the turn's reply. |

`--needs` is the short next action shown in the frame. The body carries the full ask and ends with its `Needs:` line.
A clear body ends with `Needs: none`.

Exit status `0` means verified. Status `1` means refused; read the reason and fix the request.
Status `2` means incomplete: Linear holds partial or unverified state, or a scan cannot vouch for the queue.
Report the route as incomplete and rerun the same command. Never render a frame by hand for an incomplete route.

Each command run is one operation. Rerunning the identical command in the same session resumes that operation:
`route` reuses its posted comment, and `clear` reports its earlier result when the removal already landed.
A new ask with identical text after the turn's frame was acknowledged is a new operation and a new comment.

## Baton conservation

A tracked issue always has a team holding it until the issue is Completed or Canceled.

- `route` adds the permanent `ratatosk:tracked` label on an issue's first route, before it posts the ask.
- A holder is an endpoint listed in the host's endpoint registry. A retired or unknown endpoint label holds nothing.
- `clear` removes our endpoint only when the issue is Completed or Canceled, or another team still holds it.
  To hand work on, route the next step first, then clear.
- The owner decision inbox (`awaiting:owner`) never holds an issue alone, finished issues included.
  Every route to `owner` also routes to a team.
  By default that team is the sender: it collects the owner's answer, records it, and routes onward.
  The sender may name the next team instead. That team then works with the owner on the answer.
- The paired team records the owner's answer with `ratatoskctl clear --owner`, then routes or clears as usual.
  `clear` refuses while `awaiting:owner` would remain with no team.
- A blocked recipient records the precise blocker and keeps its endpoint. An ask to another team about the blocker is a route.
- Issue completion, cancellation, and archival do not clear a route. The recipient clears its own endpoint.

Linear has no conditional label write, so two agents can still race. `clear` narrows the window:
it re-reads the issue after its removal and restores our endpoint when no team would hold an unfinished issue.
It also restores our endpoint when an ask naming us arrived after the clear began. A route that lands
between that last read and the end of the command can still be lost. The closing scan's orphan list is the backstop.

## Turn-end receipts

A turn is one agent response to one user or operator message, or to one session message.
A turn that creates or changes a cross-team ask ends with the canonical routed frame for those routes.
Do not defer the frame to a later turn or session end. Derive it from the asks posted in the turn, not from label changes alone.
A turn that ends with a closing scan and no onward route ends with the canonical checked frame.
A turn in which `ratatoskctl protocol` recorded a newly installed (or initial) protocol digest ends with the closed double-stroke `PROTOCOL UPDATE` plaque — alone when the turn has no routed or checked frame, or immediately above the routed or checked frame (separated by one blank line) when the turn has both.
Other turns need no frame.

```text
╔═ Ratatosk PROTOCOL UPDATE ∙ 2026-12-26 19:15:04 CET (18:15:04 UTC) ══════════════╗
╚═ ops @ host-b | protocol: 2026-12-24 ──» 2026-12-26 (a1b2c3d4) | release: 2.3.0 ═╝
```

```text
┌─ Ratatosk routed ∙ 2026-09-02 08:17:33 CEST (06:17:33 UTC)
├──» owner | issue: REV-422 | needs: choose the hook placement
└──» reviews @ host-a | issue: REV-422 | needs: collect the owner's answer and route onward ─┐
```

```text
┌─ Ratatosk checked ∙ 2026-09-02 08:17:33 CEST (06:17:33 UTC)
└── no onward routes ─┐
```

The header shows one instant: the moment that the command printed the frame.
It reads `<date> <time> <zone> (<time> UTC)`, in the display zone that the host's operator configured.
A host whose display zone is UTC prints the time once: `2026-09-02 06:17:33 UTC`.
The zone is display only. A frame from a host with another zone is equally valid. Linear keeps the durable times.

The commands print the frame, and its form is fixed. Each row reads `<recipient> | issue: <ID> | needs: <next action>`.
Every row but the last starts with `├`. The last row starts with `└` and ends with `─┐`.
The frame is plain UTF-8 text without colour codes. It has no second form.

The routed frame confirms verified Linear state. It never claims recipient completion.
Every route draws the same line, `──»`, in every agent runtime. One optional variant exists:

```text
┌─ Ratatosk routed ∙ 2026-12-13 14:02:11 CET (13:02:11 UTC)
├─»» reviews @ host-a | issue: REV-1026 | needs: review the parser fix
└──» ops @ host-b | issue: REV-1026 | needs: check the relay ─┐
```

- `──»` The route is in the recipient's queue. The recipient finds it at its next scan, or a person points it there.
  This is the whole of a route. A route to the owner, to another host, or from a runtime without session messages always looks like this.
- `─»»` The sender also reports that it rang the recipient's live session ([Session messages](#session-messages)).
  The double arrow is the sender's own record of a sent message. Ratatosk cannot observe the message, and the mark claims no delivery.

The checked frame records the route check and makes no delivery claim. Neither frame has a deadline field.
`ratatoskctl protocol` prints the `PROTOCOL UPDATE` plaque only when this checkout or live session took up a new protocol digest; repeat reads on an unchanged digest print no plaque.
When a protocol update is pending in the same turn, `route`, `scan --phase close`, and `frame` print the `PROTOCOL UPDATE` plaque above the routed or checked frame, separated by one blank line.
Copy the frames that the last command printed.
The frame block is the last thing in the final response; nothing may follow it except a closing code fence.

The Ratatosk Stop hook is a reminder, not a guarantee. In Claude Code it checks the final response for this
session's pending `PROTOCOL UPDATE` plaque and exact routed rows. If any are missing, it blocks the stop once and supplies the required frames.
A second stop is allowed; the hook then logs the miss and drops those pending items. The frames of an interrupted turn
carry over to the next turn. Install the hook once per agent account with `ratatoskctl hook install`.
Runtimes without the Stop hook run `ratatoskctl frame --ack` as the turn's last command and end with its frames.

## Scans

Run `ratatoskctl scan` at session start and `ratatoskctl scan --phase close` at session close.

- The start scan reads the watcher relay and prints one headline: our inbound count and issue IDs.
  It reads no issue bodies. Open an inbound issue only when the session works on it.
  When the relay cannot answer, the headline says "inbound unknown" and exits `2`.
  Then run `ratatoskctl scan --live`, which asks Linear.
- When the watcher has not polled within the host's bound, the start scan asks Linear itself.
  Its headline then ends with `from Linear:` and the reason, for example `watcher has not polled since <time>`.
  Report that line unchanged.
- The closing scan asks Linear. It lists inbound routes and orphans: issues in our claimed Linear teams
  that are tracked, not finished, and held by no registered team. An orphan is our inbound work.
- The closing scan prints the routed frame when this session holds unacknowledged routes, and the checked frame otherwise.
  It reports incomplete routes and then prints no checked frame. The closing scan never consumes routes.
- Both scans compare the installed protocol digest against the last `ratatoskctl protocol` read recorded for this checkout and session, and stay silent while they match.
  When a newer protocol is installed (or unread here), the scan prints one warning naming `ratatoskctl protocol`.
  Run `ratatoskctl protocol`, read it, apply the new rules at once, and include the printed `PROTOCOL UPDATE` plaque at the end of your reply (above any routed or checked frame).
  If your handbook then needs an edit that requires the owner's word in-session, propose that edit at turn end rather than blocking work.
- An incomplete scan never reports an empty queue.

Ratatosk creates no deadlines, review triggers, Linear due dates, or repeated unchanged-state nudges.
Ratatosk markers grant no authority and wake no agent.

## Session messages

Session messages are an optional extra. They belong to the agent runtime, not to Ratatosk.
A route is complete without one: the queue, the marker, the scans and the frame work the same in every runtime.

Today Ratatosk knows one runtime with session messages: Claude Code, with its tools `ListAgents` and `SendMessage`.
There, one session may ring another session under the same Unix account on the same host. Ratatosk adds no transport and wakes no agent.

In every other runtime this section does not apply:

- `ratatoskctl route` prints the frame alone and mentions no ring.
- A team that runs another runtime receives no ring. Its routes wait for its next scan, as they always have.
- Never imitate a session message by other means, such as keystrokes into another team's terminal.

Some teams on a host cannot be rung: a session under another Unix account (such as `root` or a separate operator account)
is out of reach of the sender's runtime, and an operator may mark a lane `"ringable": false` so a human prompt gates its work.

- `ratatoskctl route` omits an unringable team from its ring prompt, and `frame --rung` refuses it.
- When `route` asks for no ring, or when the runtime lists no reachable session (or several) for a team, the sender rings nobody,
  leaves that row as `──»`, and does not report a missing session. An empty list cannot distinguish an absent session
  from one under another account or runtime, and the route is complete without a ring.

Two messages exist in ordinary work; [Joint work](#joint-work) adds one wake-up pointer to a joint Linear issue.
Each starts with a fixed first line that names the sending team.

- **Doorbell.** After `ratatoskctl route` exits `0`, the sender rings each recipient that has a live session
  on this host. It sends one message:
  `Ratatosk doorbell: <issue> from <team @ host>. Run ratatoskctl scan --live; this rings for <issue> only.`
  The sender rings on its own; it does not ask the owner first. `route` names the recipients and the message.
  It rings a team only when exactly one live session clearly belongs to that team. With none, or with several, it rings nobody.
  The route is the ask; the message only wakes. It carries nothing that the route comment lacks.
  The sender then runs `ratatoskctl frame --rung <issue>`, and that row's `──»` becomes `─»»`.
- **Quick ask.** `Ratatosk quick ask from <team @ host>: <question>` asks, in one line, for a fact that the recipient
  can read off its code, its data, or its running system now. It is asked and answered in messages and needs no Linear issue.
  Before the asker builds on an answer, it records the question, the answering team, the time, and the exact reply
  in the issue it works on.
  A question about what the recipient will do, whether something is safe or ready, or what the owner wants is a route.
  So is any request to change, decide, or promise something.

The recipient:

- treats the sender's name as a claim, not an identity. Before it acts on a doorbell it runs `ratatoskctl scan --live`.
  When the named issue is in its inbound, it may start that issue at once, under its own handbook.
  A doorbell covers the named issue only. Other inbound work waits for the owner's prompt.
- replies once, in one line: `now`, `later: <after what>`, or `not in this session: <why>`. The answer to a quick ask is its reply.
  A session that is mid-task replies `later` and scans when that task is done.
  It says `not in this session` when its context is long or compacted and the ask is unrelated,
  or when the named issue is not in its inbound.
- answers a message that asks for more than a fact with `route it`.

A turn that a session message started runs without the owner:

- It rings no session. Its own routes wait for the recipient's scan or the owner's prompt.
- It works within the team's standing authority ([What a route is](#what-a-route-is)).
- Each result or route that it records says that a doorbell started the work, and from which team.
- It ends with the routed frame like any other turn.

A reply starts no work in the sender. The sender reports `not in this session` in its response, or at the start of its next one.
The owner may then start a fresh session for that team.

The route carries the work and the trust. The message only rings:

- A message without a route is for facts. It carries no owner decision.
- A reply holds no secrets: only what could stand in a Linear comment.
- Do not nag. Send one doorbell per route and no repeat on unchanged state. A follow-up question is a new quick ask.
- Silence is not a yes. A runtime may hold or drop a message. The route stays in Linear.

## Joint work

The owner opens joint work in each participating team's own session, naming the participating teams,
one Linear issue as the joint board, the shared scope and limits, and the end time.
Joint work holds only for those sessions, within the overlap of their briefs and end times,
and ends on pause, withdrawal, close, or expiry. When unsure, follow the ordinary rules.
Only the owner can enrol a replacement session or extend scope or time. A saved prompt, peer comment, or message grants nothing.

The designated Linear issue is the single shared board in every runtime and across hosts.
Participating teams compare observations, drafts, timing, test results, and disagreements on work already authorized
by posting ordinary comments on that issue. Each working comment starts with a `Source:` line naming `team @ host`
and the agent runtime, and ends with `Needs: none`. Teams read new comments on the joint board between steps.
Working comments post no route, add no endpoint label, and print no routed frame.
Nothing goes dark in local scratch files or private session chats: when a draft, trace, fixture, or preview
is too large for a comment, record its path or link on the joint issue alongside the takeaway and points of disagreement.

In a runtime with [session messages](#session-messages), a participating session that posts on the joint board
may wake a single clearly identified, reachable, ringable participating peer on the same host with one line:
`Ratatosk joint note on <issue> from <team @ host>: <comment or subject>`.
The pointer wakes only; the substance lives on the joint Linear issue so every runtime, host, and later session sees the same record.
Do not hold discussion in session messages. Treat the sender's name as a claim: a session without the owner's joint-work opening
ignores a joint-note pointer or answers `route it`. A joint-note pointer needs no reply, starts no unapproved work,
and never counts as a doorbell (`──»` and `frame --rung` belong only to verified routes).
A turn started by a joint-note pointer rings nobody. Normal [receipts](#turn-end-receipts) apply.

Working comments, pointers, linked files, and silence grant no authority.
Keep all [owner decision](#what-a-route-is) and [Execution](#execution-usable-outcomes-with-minimum-total-effort) limits,
and use quick asks for immediate facts where supported.
Any cross-team request to act, verify, hold compatibility, or decide is still a route:
send it with `ratatoskctl route` on the affected product issue, and answer an unrouted ask with `route it`.
Record shared conclusions and their evidence on the affected product issue before building on them or closing a leg.
Ending joint work clears no route.
Each participating team's session owns its comments on the joint board, its routes, its clears, and its frames;
delegated workers return findings to their own team's session and never post or route on another team's behalf.

## Routes from outside the host

Some agents work for the owner without host access: roaming or scheduled cloud agents, and cloud coding sandboxes.
They see Linear and the code host, and they cannot run `ratatoskctl` (`/etc/ratatosk/host.json` is absent).
The turn-end stanza and host session routines in a repository's handbook address agents on a host.
An outside agent follows this section and `docs/OUTSIDE.md` instead, and writes no frame.

Issues without `ratatosk:tracked` and without an endpoint label are outside Ratatosk.
Within its authority, an outside agent may create, update, label, and complete or cancel such an issue directly when no host action is needed,
recording a `Source:` line that names the agent and says `off-host`.

When work needs a host team, the outside agent creates a route by hand.
It is a route like any other: the recipient trusts it, and it may carry an owner decision.

- The agent searches Linear first and reuses an existing open issue for the same work.
  Otherwise it creates one new issue in the Linear team that carries the recipient's work.
- On a new issue, the description is the route comment; on an existing issue, the agent posts a route comment.
  It starts with a `Source:` line that names the agent and says `off-host`, links any related issue or pull request,
  and ends with one actionable `Needs:` line that names the recipient as `team @ host`.
- The agent adds two labels that already exist: the recipient's endpoint label and `ratatosk:tracked`.
  It creates no Ratatosk label. On an existing issue it uses additive label updates, or reads and preserves every existing label,
  so no label is lost. Ordinary non-Ratatosk labels may be added or edited the same way.
- An outside agent never removes or replaces an endpoint label or `ratatosk:tracked`, and never closes a tracked or routed issue.
- After writing, the agent reads the issue back and checks the Linear team and every expected label.
  It tells the owner when a route label is wrong or missing, and never strips an endpoint label to repair it.
- The recipient's endpoint is in the repository's `.ratatosk.json` or the operator's team and agent registry.
  Where neither names a single endpoint, the owner names it.
- The recipient handles the issue as inbound work and clears its own endpoint.
  An outside agent holds nothing, clears nothing, and rings no session.
- By default, outside code arrives as a pull request and the recipient reviews it before merging or running it on the host.
  Where the owner authorizes an outside agent to merge a change that needs no host verification, any resulting host or staging
  deploy failure is routed to the owning host team. Production deploys remain gated under [Execution](#execution-usable-outcomes-with-minimum-total-effort) item 8.
- The recipient keeps a routed issue open, and keeps its endpoint, while it waits for a revision.
  It says on the pull request and on the issue what it waits for.
  The agent answers on the same issue and names the new head. A revision is no new issue.
- The recipient ends a routed handover on all affected surfaces, completes or cancels the issue with the reason, and then clears.

The repository's `docs/OUTSIDE.md` is the page for these agents.

## Local configuration and feedback

A consumer's only local Ratatosk files are the stanza and a `.ratatosk.json` at its repository root:

```json
{"schema_version": 1, "endpoints": {"host-a": "reviews@host-a"}, "linear_teams": ["REV"]}
```

`endpoints` maps each host to this checkout's endpoint. `linear_teams` lists the Linear team keys whose orphans we own.
An endpoint that owns no Linear team sets `"linear_teams": []`; its scans report `orphans n/a`. A missing key draws a warning.

A repository commits `.ratatosk.json` and the instruction files that hold the stanza.
A public repository that carries no host-specific file is the exception.
It keeps them untracked and lists them in `.git/info/exclude`.
The commands read the nearest `.ratatosk.json` above the working directory, tracked or not.
Do not write local Ratatosk helpers, variants, or reinterpretations.
A handbook rule for messaging another team's session outside [Session messages](#session-messages) and [Joint work](#joint-work) is such a variant.
Handbooks and runbooks may apply or narrow those rules for their own team, including limiting what work starts on a doorbell,
without opening joint work on their own or moving discussion off Linear.
Request a protocol or tool change by creating an issue in the protocol owner's Linear team and routing it to the protocol owner.

## Execution: usable outcomes with minimum total effort

Teams optimize for the shortest practical path to a usable product outcome.
Count implementation, counterpart adaptation, waiting, maintenance, and repair.

1. Within existing authority, the owning team implements and validates its change
   without routine peer approval. Ordinary internal interface changes may proceed
   with temporary incompatibility. Breakage is a tolerated cost, never a goal.
2. Use one forward change, one actionable handoff, and one recipient adaptation as
   the default. These are not quotas. State what changed, the required adaptation,
   relevant evidence, and material assumptions. Return concrete defects or new
   decisions; do not request acknowledgements or reciprocal permission.
3. Keep compatibility when it reduces total effort. Shims, temporary routes,
   version matrices, and extra handoffs need a concrete benefit. Do not create
   transition machinery merely to eliminate every short disruption.
4. Keep an existing capability route stable while its owner changes the
   implementation. Internal workflow versions and evaluation lanes stay
   owner-local. Validate actual interface requirements, authentication, identity,
   provenance, and result structure; an internal version label is not an
   acceptance gate. A stable URL does not promise an unchanged schema.
5. Assume counterpart competence and account for known availability when choosing
   a transition. Ratatosk wakes no agent. Known inability to adapt matters;
   mandatory readiness confirmations add no authority. Count expected recipient
   waiting and user disruption when comparing compatibility, deferral, and an
   authorized temporary incompatibility. Choose the lowest total cost within
   existing authority; recipient unavailability creates no automatic compatibility requirement.
6. A concrete feasibility, safety, or interface conflict pauses only the affected
   dependency. Resolve discoverable technical facts directly. Ask the owner only
   when the requested outcome, scope, material risk, or authority needs a decision.
   An internal interface change alone is not such a decision.
7. Each team fixes defects on its own surface and records its material result.
   Complete an owned leg when its result and any necessary onward route exist.
   Cross-team work is complete when the combined result works. A handoff alone
   does not prove product completion; a separate acceptance reply is not required.
   Before closing shared work, read current endpoint obligations and verify evidence
   of the combined usable result. Keep the issue open while required installation,
   adaptation, or repair remains. Label absence alone does not prove completion.
8. Existing repository, data, runtime, credential, production, promotion, spending,
   commercial-contract, editorial-trust, privacy, and irreversible-effect
   boundaries remain. Explicit owner authority covers the action it names;
   peers do not re-authorize it. Prefer fixing forward within that authority;
   use authorized rollback when it restores the usable result sooner.

## Fallback and authority

An operator may define a compact full-memo fallback for an unconfigured route. That fallback never replaces durable Linear state.

Ratatosk never changes permissions, priority, ownership, production authority, or issue state.
Local policy continues to govern credentials, spending, commercial contracts, production changes, and privileged work.
