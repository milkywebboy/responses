# Hi AUDIT × Responses

A small, local web app for running a Hi AUDIT Agent scan and reviewing the
result with your own OpenAI Responses API account. Enter a local path, start an
audit, and read a concise review in your browser.

The scan is performed by the separately installed **Hi AUDIT Agent** and the
Hi AUDIT service. This repository contains the app and integration only; it
does not include the Hi AUDIT analysis engine.

<img src="docs/images/background-review.svg" width="420" alt="Start a Hi AUDIT review, keep working while Responses runs in the background with Multi-agent enabled, then check the report. Keep the local app running; reload the same tab.">

The local app sends source to Hi AUDIT, then forwards the audit report to OpenAI for a background review.

## Requirements

- Node.js 20 or later.
- Hi AUDIT Agent installed and available as `hiauditagent` on your PATH. Get
  installation instructions and a Hi AUDIT API key from the [Hi AUDIT setup
  page](https://app.hiaudit.io/api-keys?tab=install).
- An OpenAI API key with access to the Responses API and a model that supports
  [Multi-agent](https://developers.openai.com/api/docs/guides/responses-multi-agent).
  The default is `gpt-6.2-sol`; check your account's model availability.
- An internet connection and permission to audit the chosen files.

## Get started

```sh
git clone https://github.com/milkywebboy/responses.git
cd responses
cp .env.example .env
```

Edit `.env` and set both `HIAUDIT_API_KEY` and `OPENAI_API_KEY`. Optionally set
`OPENAI_MODEL` and `HIAUDIT_AGENT_PATH` if needed. Keep `.env` private: it is
excluded from Git and must not be committed or shared. Values specified in
`.env` take precedence over inherited environment variables.

On macOS or Linux, restrict the file to your own account before starting:

```sh
chmod 600 .env
```

On POSIX systems the app checks the file owner and permission bits before
reading `.env`. This check does not establish whether access control lists
(ACLs) grant additional access. On Windows, file ownership and access controls
must be managed separately.

```sh
npm start
```

Open the **entire private link** printed in the terminal, including its fragment,
in your browser. The link grants access to start audits on this local instance;
do not share it. Each restart creates a new link, so use the new link after
restarting. Then enter the absolute path to a file or directory you are
authorized to audit and start the scan. The review runs in the background while
the local app remains running. You can reload the same browser tab to check its
status or retrieve the result; the tab stores only the local job identifier, not
the report or API keys. If browser session storage is unavailable, keep the tab
open. Closing the tab loses the identifier. Completed and failed jobs are held
in the local app's memory for up to one hour (and may be evicted sooner); all
local jobs are lost when the app restarts.
Keep the tab open until the review has started. If the initial response is lost,
the job may run without the tab receiving its identifier, so it cannot resume it.

The per-instance access token prevents clients without the token from starting
an audit, including other local OS users. It is not a security boundary against
malicious processes running as your OS user, browser extensions, or anyone who
can see the private link or terminal output. Use a trusted local environment.

## How the review works

The Responses API request enables **Multi-agent (beta)**, with at most two
subagents running concurrently. The model is asked to consider the evidence and
defensive remediation from separate perspectives before synthesizing a final
review. The model decides whether to delegate; a subagent is not guaranteed
to run. Any subagents use the same model, so this is not an independent review
by different models.

The app submits the review with Responses API **background mode** and polls for
the result. The default completion window is `soonest`. Keep the local app
running while it checks the response; closing or restarting the app does not
automatically cancel work already submitted to OpenAI, and closing or reloading
the browser tab does not cancel it. On a local review timeout or tracking error,
the app makes a best-effort cancellation request when it has a response ID;
cancellation can fail and is not guaranteed.
See the [background mode guide](https://developers.openai.com/api/docs/guides/background).

Only the completed Hi AUDIT report is sent to OpenAI for this step. The request
does not give the model tools to scan or read additional local files. The app
shows the root agent's final review; the original scan remains performed by
Hi AUDIT Agent and its service using your Hi AUDIT API key.

Multi-agent is a beta feature and its API or model availability may change.
Use a supported model for `OPENAI_MODEL`; unsupported models cannot complete
this review. Delegation can take longer and consume more tokens than a single
response, so check your OpenAI usage and account limits.

## Data and costs

- Hi AUDIT Agent uploads scoped source files to the Hi AUDIT service for the
  scan. Directory scans may include configuration files, so inspect the scope
  for sensitive contents before submitting it. Consult your Hi AUDIT account's
  terms and data controls before use.
- The Hi AUDIT report, which may contain code snippets or sensitive information,
  is sent to OpenAI for the review. Review the [OpenAI API data controls](https://developers.openai.com/api/docs/guides/your-data)
  that apply to your account before submitting confidential data. The request
  sets `store: false`, but background mode still temporarily stores response
  data for processing and retrieval; this does not enable Zero Data Retention.
- Hi AUDIT Agent may write a `.hiaudit_colmad_session` cache in the target
  directory to resume a scan. Review this file before sharing the workspace.
- Your own Hi AUDIT and OpenAI accounts, quotas, and charges apply separately.
- Audit results require human review. A completed scan is not proof that a
  project is secure, and an AI-generated review may be wrong or incomplete.

## Development

```sh
npm test
```

Tests use simulated Hi AUDIT and OpenAI responses; verify the integration with
your own accounts before relying on a live run.

Never commit credentials, source code submitted for scanning, or audit reports.

## License

The integration code in this repository is available under the [MIT license](LICENSE).
Hi AUDIT Agent, the Hi AUDIT service, and the OpenAI API have their own terms.
