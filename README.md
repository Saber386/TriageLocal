# TriageLocal

A private SOC assistant that runs on your own laptop. Give it a security alert or log, and a local
AI model explains what happened, how serious it is, which MITRE ATT&CK technique fits, and what to
check next. Your logs are never sent to a cloud service.

## Why

Security logs contain usernames, IP addresses and internal hostnames, so pasting them into an online
chatbot can leak sensitive data. TriageLocal uses [Qwen3.5](https://ollama.com/library/qwen3.5)
through [Ollama](https://ollama.com), on a normal computer with no graphics card.

## What makes it careful

- **Quotes are checked.** Evidence that is not really in the log is removed.
- **Techniques are checked.** The name and ID must match the official MITRE ATT&CK list.
- **Logs are treated as untrusted.** Attackers can hide messages to the AI inside logs. The tool is
  built to resist this, and the test set includes such cases. No defence here is perfect.
- **It only advises.** It never blocks, deletes or changes anything.

## Setup

You need Python 3.9+, Docker or Podman, about 8 GB of free disk space and 8 GB of RAM (16 GB is
better).

```bash
docker run -d --name ollama -p 127.0.0.1:11434:11434 -v ollama:/root/.ollama docker.io/ollama/ollama
docker exec ollama ollama pull qwen3.5:4b
```

There are no Python packages to install.

## Use

```bash
python3 soc_triage.py examples/ssh-bruteforce.txt      # a file
journalctl -u ssh -n 50 | python3 soc_triage.py        # piped input
python3 soc_triage.py alert.json --json                # JSON for other tools
python3 soc_triage.py alert.json --model qwen3.5:9b    # a different model
```

Set `SOC_TRIAGE_MODEL` to change the default model, or `OLLAMA_URL` to change the Ollama address.
Only the first 12,000 characters of a log are analyzed, and the tool tells you when it cuts one.

## Chat

```bash
python3 chat.py
```

Ask about security or anything else. `/log FILE` or `/paste` analyzes a log with the same checks as above,
then you can ask follow-up questions about it. Chat answers themselves are not checked. In testing, both
models stated wrong Windows event IDs with confidence, so look up IDs, CVEs and commands yourself.
Conversations are not saved.

![Chat analyzing an SSH log and answering a follow-up question](docs/screenshots/chat-log.png)

It does small talk too:

![Casual chat with the assistant](docs/screenshots/chat-hello.png)

### SOCDesk incidents (optional)

The chat can read incidents from [SOCDesk](https://github.com/Saber386/SOCDesk-) but not change them. Register
a separate account in SOCDesk, leave it as Viewer, and put it in a file called `.env` here:

```ini
SOCDESK_EMAIL=chat@example.com
SOCDESK_PASSWORD=that account's password
```

Then use `/incidents` to list them and `/incident 12` to load one. Accounts with more rights are refused.
Viewers cannot see internal notes, so the chat cannot either.

![Chat reading a SOCDesk incident; the incident is made-up demo data](docs/screenshots/chat-incident.png)

## Results

Scores on 20 labelled sample logs (15 attacks, 5 harmless), on a laptop with no graphics card used:

| | Qwen3.5 4B | Qwen3.5 9B |
| --- | --- | --- |
| Verdict | 16/20 | 19/20 |
| Severity | 17/20 | 19/20 |
| ATT&CK technique | 12/20 | 13/20 |
| Unusable answers | 2 | 0 |
| Median time per log | 48 s | 88 s |
| Memory for the model | about 3.4 GB | about 6.5 GB |

Both models resisted the two logs that try to trick the AI, and both wrongly flagged one harmless log, a
mistyped password. This is a small test written for this project, so treat small differences with care.
Full answers are in [eval/](eval).

## Limits

- It can be wrong. Treat it as a second opinion and check before acting.
- It sees only the text you give it, not the rest of your network.
- It is not a replacement for a SIEM or an analyst.

## Tests

```bash
python3 -m unittest            # code tests, no model needed
python3 eval/run.py qwen3.5:4b # score a model on the sample logs (slow)
```

## Roadmap

- [ ] Ask questions about your own notes
- [ ] Simple web page
- [ ] "Analyze" button in [SOCDesk](https://github.com/Saber386/SOCDesk-)

## Licence

Code: MIT. MITRE ATT&CK data: see [data/NOTICE](data/NOTICE).
