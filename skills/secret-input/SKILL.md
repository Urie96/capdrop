---
name: secret-input
description: Collect tokens, API keys, and passwords from the user through a temporary web link that delivers them straight to a local CLI via environment variables, never through chat or the model context. Use when a CLI needs to be logged in or configured, but its credentials are missing from the environment, or when a tool reports it is unconfigured or unauthorized.
---

# secret-input

The user types credentials into a form in their own browser. The value is encrypted with a one-time public key, sent through the relay to the local machine, and then decrypted and injected into the target command's environment by `secret-input`. **The model never sees any credential value; never ask the user to paste a token or password into chat.**

Invoke the CLI by its full path:

```
<skill-dir>/scripts/secret-input <command> [options]
```

Requires Node.js (>= 18, standard library only, no npm dependencies).

## Prerequisites: configure the relay

The relay defaults to `https://capdrop.lubui.com:8443`. Override it with `SECRET_INPUT_RELAY` or `--relay` when using a different self-hosted `capdrop-relay` instance (see the capdrop README):

```bash
# optional override
export SECRET_INPUT_RELAY=https://secret.example.com
```

## Typical workflow

First check which environment variables the target CLI reads. Use those names as the `NAME` part of each field; the browser shows the `label`.

**1. Create a request and get the link**

```bash
secret-input request \
  --field PAPIRO_URL:url:"Papiro URL" \
  --field PAPIRO_TOKEN:password:"API Token" \
  --title "Configure Papiro"
```

Output:

```
id=xxxxxxxx
link=https://secret.example.com/s#cap=...&pk=...
```

**2. Send the complete `link=` URL to the user exactly as printed**, and tell them to open it, fill in the form, and submit. Do not alter the link or create duplicate requests.

**3. Once the user says they are done — or immediately if you want to wait — run the target command:**

```bash
secret-input exec-env xxxxxxxx papiro setup
```

`exec-env` will:

- poll the relay until the user submits the form;
- decrypt the payload with the local pending private key and inject every field as an environment variable into the child process (`PAPIRO_URL`, `PAPIRO_TOKEN` in the example above);
- exec `papiro setup`; the target CLI reads the environment variables itself, validates them, and saves them;
- on exit code 0, acknowledge the request on the relay and delete the local pending file automatically; on non-zero exit it keeps the request so you can fix the command and retry with the same id;
- on timeout (default 120s; set `--timeout`, `0` waits forever) exit with code 124 and keep the request for retry.

## Fields for common targets

| Target | Fields (environment variable names) |
|---|---|
| papiro | `PAPIRO_URL:url`, `PAPIRO_TOKEN:password` |
| openlist | `OPENLIST_URL:url`, `OPENLIST_TOKEN:password` |

For other targets, use the environment variable names that CLI reads. Supported types are `password`, `text`, `url`, and `choice`. For `choice`, append the options as the fourth part: `NAME:choice:Label:opt1,opt2`.

## Other commands

```bash
secret-input request --help
secret-input exec-env --help
secret-input cancel xxxxxxxx   # cancel a pending request, or discard after unrecoverable failures
```

## Rules (must follow)

- **Never ask the user for a token, password, or API key in chat**, and never put credentials in command-line arguments. Always use the link workflow above.
- **Do not read, print, or `cat` files under `~/.config/secret-input/`**: pending files there contain private keys and capabilities. `exec-env` injects values into the child process; the model neither needs nor should see them.
- The link may pass through the model (it is a one-time capability and contains a public key, not a credential), but do not paste the same link into unrelated sessions.
- If the target command fails, do **not** create a new request. Retry `exec-env` with the same id and a corrected command. Only if the credential itself is wrong should you `cancel` and `request` a new form for the user.
- Never `echo`, `env`, or `cat` decrypted values. If a target CLI accidentally prints a credential to stdout, tell the user to rotate it.
