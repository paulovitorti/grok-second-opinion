# grok-second-opinion

A tiny, dependency-free Python CLI that sends a git diff to **Grok** (xAI)
and asks for an adversarial second review: real defects only, each with
severity, file and line when available, the exact input that fails, and a
concrete suggested fix. If Grok finds nothing real, it says so and names
the hardest input it checked.

## Why a second reviewer from another company?

Most AI-written code is reviewed, if at all, by the same model family that
wrote it. That reviewer tends to share the author's blind spots. Sending
the diff to a model from a different company is a cheap way to get a
genuinely independent opinion before you merge. This tool keeps that to one
command and one structured answer, instead of a chat session you have to
paste code into.

## Install

Requires Python 3.10+. No third-party dependencies.

```bash
git clone https://github.com/paulovitorti/grok-second-opinion
cd grok-second-opinion
pip install .
```

No API key is needed for the free path below. The optional direct API
path needs an xAI API key from <https://console.x.ai>:

```bash
export XAI_API_KEY="xai-..."
```

## Usage

Review the current uncommitted changes:

```bash
git diff | grok-second-opinion
```

Review a saved diff file, get JSON for scripting, or pick a model:

```bash
grok-second-opinion change.diff
git diff | grok-second-opinion --json
git diff | grok-second-opinion --model grok-4-1-fast
```

See exactly what would be sent, without a key or any network call:

```bash
git diff | grok-second-opinion --dry-run
```

Useful flags: `--max-diff-chars` (default 60000, larger diffs are rejected
with a clear error so you split the review), `--timeout` in seconds.

## Free path, no API

The Grok chat free quota does **not** become API credit: the API is a
separate, optional, paid product with its own prepaid billing. You do not
need it. Generate a paste-ready prompt (secrets redacted the same way),
paste it into Grok chat or the console Playground, save the reply, and
parse it back into the same structured review:

```bash
git diff | grok-second-opinion --prompt > prompt.txt
# paste prompt.txt into Grok chat, save its reply as reply.txt
grok-second-opinion --parse-response reply.txt
# or: cat reply.txt | grok-second-opinion --parse-response -
```

`--parse-response` accepts the reply as-is: bare JSON, a ` ```json `
fenced block, or JSON with prose around it. It validates the verdict
against the defects list and renders markdown, or JSON with `--json`.
No key, no network call, no API spend; the only cost is one paste.

## Real run, 2026-12-26, free path

This is a real run, not a fabricated example. The diff in
`examples/sample.diff` is a small planted sample (the empty-list guard in
`average()` was removed), but the review below is Grok's actual reply.

How it was produced, at zero cost and with no API call:

```bash
grok-second-opinion --prompt examples/sample.diff > prompt.txt
# prompt.txt pasted into the Grok app on the author's free account;
# Grok's reply saved verbatim as examples/grok-response-2026-12-26.json
grok-second-opinion --parse-response examples/grok-response-2026-12-26.json
```

The exact Grok model was not recorded for this run, so it is not claimed
here. Grok found the planted defect: `average([])` raises
`ZeroDivisionError`, severity high, at `stats.py:3`. The parsed output
was:

```markdown
## Second opinion: 1 defect(s) found

### 1. [HIGH] stats.py:3
- Failing input: average([])
- Problem: Removing the empty-list guard causes ZeroDivisionError because len(values) is 0 and the code does sum(values) / len(values).
- Suggested fix: Restore the early return (or raise a clear ValueError) for the empty case, e.g. if not values: return 0  (or raise ValueError("empty sequence")) before the division.
```

The raw reply is in
[`examples/grok-response-2026-12-26.json`](examples/grok-response-2026-12-26.json),
so you can re-run the parse yourself.

## When not to use it

This tool reviews one diff, with no repository context. For large diffs,
whole-repo context, or a managed pull-request workflow, use a dedicated
reviewer such as CodeRabbit instead. An example GitHub Action that runs
this tool on pull requests is in `examples/github-action.yml`.

## Privacy

On the API path your diff is sent to the xAI API (`https://api.x.ai`)
and nowhere else. On the free path nothing is sent by this tool at all:
you paste the generated prompt into Grok yourself, so check it first.
Before sending, the tool redacts some obvious secret shapes in the diff
(API-key shapes, bearer and basic auth, JWTs, URL passwords,
`password = ...` style assignments, private-key blocks) and warns you on
stderr how many it replaced. That is a safety net, not a guarantee: it
will miss secrets in shapes it does not know, so read your diff before
sending it, and use
`--dry-run` to inspect the exact payload. The API key is read from the
`XAI_API_KEY` environment variable and is never printed, including in
error messages.

## Development

```bash
python3 -m unittest discover -s tests -v
```

Tests use a fake transport, so they need no key and make no network calls.

## License

MIT. See [LICENSE](LICENSE).

Built by [morelock](https://github.com/paulovitorti).
