# Hi AUDIT × Responses

A small, local web app for running a Hi AUDIT Agent scan and reviewing the
result with your own OpenAI Responses API account. Enter a local path, start an
audit, and read a concise review in your browser.

The scan is performed by the separately installed **Hi AUDIT Agent** and the
Hi AUDIT service. This repository contains the app and integration only; it
does not include the Hi AUDIT analysis engine.

## Requirements

- Node.js 20 or later.
- Hi AUDIT Agent installed and available as `hiauditagent` on your PATH. Get
  installation instructions and a Hi AUDIT API key from the [Hi AUDIT setup
  page](https://app.hiaudit.io/api-keys?tab=install).
- An OpenAI API key with access to your chosen Responses API model.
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

```sh
npm start
```

Open the local address printed in the terminal, enter the absolute path to a
file or directory you are authorized to audit, and start the scan. The first
stage can take several minutes. Once Hi AUDIT finishes, the app sends its
report to the Responses API to produce a review.

## Data and costs

- Hi AUDIT Agent uploads scoped source files to the Hi AUDIT service for the
  scan. Directory scans may include configuration files, so inspect the scope
  for sensitive contents before submitting it. Consult your Hi AUDIT account's
  terms and data controls before use.
- The Hi AUDIT report, which may contain code snippets or sensitive information,
  is sent to OpenAI for the review. Review the [OpenAI API data controls](https://developers.openai.com/api/docs/guides/your-data)
  that apply to your account before submitting confidential data.
- Hi AUDIT Agent may write a `.hiaudit_colmad_session` cache in the target
  directory to resume a scan. Review this file before sharing the workspace.
- Your own Hi AUDIT and OpenAI accounts, quotas, and charges apply separately.
- Audit results require human review. A completed scan is not proof that a
  project is secure, and an AI-generated review may be wrong or incomplete.

## Development

```sh
npm test
```

Never commit credentials, source code submitted for scanning, or audit reports.

## License

The integration code in this repository is available under the [MIT license](LICENSE).
Hi AUDIT Agent, the Hi AUDIT service, and the OpenAI API have their own terms.
