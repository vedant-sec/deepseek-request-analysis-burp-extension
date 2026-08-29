# DeepSeek Request Analyzer (Burp Suite Extension)

A Burp Suite extension (Jython) that sends requests/responses to the
[DeepSeek API](https://platform.deepseek.com/) for AI-assisted vulnerability
triage, directly from the right-click context menu.

Two modes:

- **Single request analysis** — right-click one request → get a detailed
  breakdown of potential vuln classes, interesting params/headers, and
  concrete next testing steps.
- **Batch triage** — select multiple requests (Proxy history, site map, etc.)
  → right-click → get back a ranked shortlist of which ones look most worth
  your time, with reasons and suggested next steps for each.

Built for manual bug bounty / pentest workflows where you're triaging a lot
of traffic and want a second pair of eyes on what to dig into first.

## Why Jython instead of the Montoya API

Simpler to iterate on if you already know Python, and no build step — you
edit the `.py` file and reload the extension. Trade-off is some Jython
quirks around Java string interop (documented in the code where relevant).

## Setup

1. Download the Jython standalone jar:
   [jython-standalone-2.7.3.jar](https://www.jython.org/download)
2. In Burp: **Extender → Options → Python Environment** → set the path to
   that jar.
3. **Extender → Extensions → Add** → Extension type: `Python` → select
   `deepseek_analyzer.py` from this repo.
4. A new **"DeepSeek"** tab appears in Burp. Paste your DeepSeek API key
   (get one at https://platform.deepseek.com/api_keys) and click **Save**.
   The key is stored via Burp's persistent extension settings — local to
   your Burp install/project, never sent anywhere except DeepSeek's API.

## Usage

**Single request:**
Right-click any request in Proxy history, Repeater, Target, etc. →
**"Send to DeepSeek"**. Result opens in a popup window and is also logged
in the DeepSeek tab.

**Batch triage:**
Select multiple requests (ctrl/cmd-click or drag-select) → right-click →
**"Send batch to DeepSeek (Triage)"**. Get back a ranked list: top
candidates with reasoning and suggested next steps, plus a short
"low priority" list for the rest.

## Configuration

Tunable constants at the top of `deepseek_analyzer.py`:

| Constant | Default | What it does |
|---|---|---|
| `MAX_BATCH_REQUESTS` | 25 | Hard cap on requests per triage batch |
| `PER_REQUEST_BODY_CHARS` | 1200 | Truncation length for each request body in batch mode |
| `PER_REQUEST_RESPONSE_CHARS` | 1500 | Truncation length for each response body in batch mode |

Single-request mode truncates response bodies to 4000 chars (see
`AnalyzeRunnable` in the code).

## Notes / limitations

- Uses Java's `HttpURLConnection` directly — no external pip installs
  needed in Jython.
- Batch mode is one blocking API call per batch (runs on a background
  thread so the Burp UI doesn't freeze, but results come back all at once).
- Truncation is per-request in batch mode, so large individual bodies get
  cut — bump the constants above if you want more context per item at the
  cost of a larger/slower/pricier API call.
- This is a personal tool built iteratively — no test suite, no CI. PRs
  welcome but treat it as a working prototype, not production software.

## Roadmap / ideas not yet built

- Request pair / diff mode (compare two requests, e.g. IDOR testing across
  accounts)
- Per-vuln-class prompt presets (IDOR, SSRF, auth bypass, etc.)
- Passive background triage on Proxy traffic with comment-field flagging
- Program/scope context fed into every analysis
- Follow-up chat per analyzed request

## License

MIT (or pick your preferred license before pushing).
