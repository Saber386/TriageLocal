# TriageLocal

**My first project was [SOCDesk](https://github.com/Saber386/SOCDesk-), a place to track security incidents.
For my second, I built an AI assistant to help me manage it.** (Built my second project to manage my first one) 

I type `/incidents` in my terminal to see what needs attention, open one with `/incident 7`, and ask about it
in plain English. By default everything runs on my laptop: no cloud, no API key, no graphics card, and no logs
leaving the machine.

![Asking TriageLocal about a SOCDesk incident; the incident is made-up demo data](docs/screenshots/chat-incident.png)

*Real answers from the local model, about a made-up demo incident.*

## Two projects, one workflow

```mermaid
flowchart LR
    A[Laptop logs] --> B[SOCDesk collector]
    B -->|opens incidents| C[(SOCDesk)]
    C -->|"/incidents and /incident 7, read-only"| D[TriageLocal chat]
    E[Any log file] -->|"/log or /paste"| D
    D <--> F[Qwen3.5 on this laptop]
    D --> G[Plain-English answers]
```

| | Project 1: [SOCDesk](https://github.com/Saber386/SOCDesk-) | Project 2: TriageLocal |
| --- | --- | --- |
| **Job** | Records and tracks incidents | Explains them and suggests what to check |
| **Where** | Web app in the browser | Chat in the terminal |
| **Built with** | React, Express, PostgreSQL | Python with no packages, Ollama, Qwen3.5 |

For example, SOCDesk's collector notices repeated failed SSH logins on my laptop and opens an incident.
I see it with `/incidents`, load it, and ask "did they get in, and what should I do first?"

![SOCDesk dashboard with demo data](https://raw.githubusercontent.com/Saber386/SOCDesk-/main/docs/screenshots/dashboard.png)

*SOCDesk, the first project, with demo data.*

**The AI can look but not touch.** It signs in to SOCDesk with a Viewer account, which cannot edit or delete
incidents, and it refuses to use an account with more rights. Decisions stay with a person.

## What you can type

| Command | What it does |
| --- | --- |
| `/incidents` | Lists unresolved SOCDesk incidents |
| `/incidents ssh` | Searches all incidents, including resolved ones |
| `/incident 7` | Loads INC-7 so you can ask about it |
| `/log FILE` | Analyzes a log file, then takes questions about it |
| `/paste` | Does the same for a log you paste in |
| `/voice` | Optional: turns reading answers aloud on or off |
| `/listen` | Optional: talk by voice: say "Initiate Triage", then ask |
| `/new` | Starts a fresh conversation |
| `/bye` | Leaves |

Or just talk to it, about security or anything else.

## Talk to it (optional)

Type `/listen`, say **"Initiate Triage"**, and ask your question out loud:

```text
Sleeping. Say "Initiate Triage" to wake me, or press Ctrl+C to type.

Yes? I'm listening.

you (voice)> What is SUID and why is it dangerous?
```

It answers aloud and waits for a follow-up, then goes back to sleep when you go quiet. Ctrl+C cuts an answer
short. Prefer typing but want to hear the answers? Use `/voice`.

Speech is handled on the laptop too, by Piper and Whisper. Voice is off until you ask for it, and the chat works
without it. [Set it up](#give-it-a-voice-optional-linux-with-pipewire).

## It reads raw logs too

Give it a log and it reports what happened, how serious it is, which MITRE ATT&CK technique fits and what to
check next.

![Chat analyzing an SSH log and answering a follow-up question](docs/screenshots/chat-log.png)

And it has manners:

![Casual chat with the assistant](docs/screenshots/chat-hello.png)

## How good is it?

This is a small regression set for spotting changes between models, not an estimate of accuracy on real alerts.
I tested two sizes of the model on 20 labelled sample logs (15 attacks, 5 harmless), using only the laptop's
processor:

| | Qwen3.5 4B | Qwen3.5 9B |
| --- | --- | --- |
| Verdict | 16/20 | **19/20** |
| Severity | 17/20 | **19/20** |
| ATT&CK technique | 12/20 | **13/20** |
| Unusable answers | 2 | **0** |
| Median time per log | **48 s** | 88 s |
| Memory for the model | **about 3.4 GB** | about 6.5 GB |

Both resisted the two logs that try to trick the AI, and both wrongly flagged one harmless log, a mistyped
password. I wrote the cases myself, so treat small differences with care. A technique counts as correct if its
parent matches: T1110.001 passes for T1110. Every answer is in [eval/](eval).

## Built to be careful

- **Quotes are checked.** In log reports, evidence that is not really in the log is removed.
- **Techniques are checked.** In log reports, the name and ID must match the official MITRE ATT&CK list.
- **Logs and incidents are treated as untrusted.** Attackers can hide messages to the AI inside them. The tool
  is built to resist this, but no defence is perfect.
- **Local by default.** If you point `OLLAMA_URL` at another computer, it receives your logs, incidents and
  questions. If you point `SOCDESK_URL` at one, it receives the SOCDesk login and your searches, and must use HTTPS.
- **It only advises.** It never blocks, deletes or changes anything.

## Try it

You need Python 3.9+, Docker or Podman, about 8 GB of free disk space (15 GB for both models) and 8 GB of RAM
(16 GB for the 9B).

```bash
git clone https://github.com/Saber386/TriageLocal.git
cd TriageLocal
docker run -d --name ollama -p 127.0.0.1:11434:11434 -v ollama:/root/.ollama docker.io/ollama/ollama
docker exec ollama ollama pull qwen3.5:4b
python3 chat.py
```

For the more accurate model, pull `qwen3.5:9b` and run `python3 chat.py --model qwen3.5:9b`.

### Connect it to SOCDesk

1. [Set up SOCDesk](https://github.com/Saber386/SOCDesk-#quick-start-with-docker) and start it.
2. Register a separate account for the AI and leave it as Viewer.
3. Create a file called `.env` in this folder. Git ignores it, so it stays on your computer:

```ini
SOCDESK_EMAIL=chat@example.com
SOCDESK_PASSWORD=that account's password
```

4. Run `python3 chat.py` and type `/incidents`.

### Give it a voice (optional, Linux with PipeWire)

[Piper](https://github.com/OHF-Voice/piper1-gpl) reads answers aloud on your own computer. Code blocks and log
reports are not read.

```bash
pipx install piper-tts
mkdir -p ~/.local/share/piper && cd ~/.local/share/piper
voice=https://huggingface.co/rhasspy/piper-voices/resolve/main/en/en_US/lessac/medium/en_US-lessac-medium.onnx
curl -fLO "$voice" -fLO "$voice.json"
```

Then type `/voice` in the chat. Ctrl+C stops it talking.

To talk to it as well, add [faster-whisper](https://github.com/SYSTRAN/faster-whisper) (about 1 GB):

```bash
mkdir -p ~/.local/share/triage-listen/whisper && cd ~/.local/share/triage-listen
python3 -m venv venv && venv/bin/pip install faster-whisper
cd whisper
base=https://huggingface.co/Systran/faster-whisper-small.en/resolve/main
for file in config.json tokenizer.json vocabulary.txt model.bin; do curl -fLO "$base/$file"; done
```

Type `/listen` and say "Initiate Triage". After an answer you can ask again without the phrase; after 8 quiet
seconds it goes back to sleep. While `/listen` is on, nearby speech is turned into text on your computer to
find the phrase. No audio is saved. If it mishears you, try lowering the microphone level.

### Use it in scripts

```bash
python3 soc_triage.py examples/ssh-bruteforce.txt      # one report for a file
journalctl -u ssh -n 50 | python3 soc_triage.py        # piped input
python3 soc_triage.py alert.json --json                # JSON for other tools
```

`SOC_TRIAGE_MODEL` changes the default model, `OLLAMA_URL` the Ollama address and `SOCDESK_URL` the SOCDesk
API address, such as `https://socdesk.example.com/api`. Plain `http://` only works for SOCDesk on the same computer.
An `OLLAMA_URL` on another computer is not checked, so use HTTPS there too.

## Limits

- It can be wrong. Treat it as a second opinion and check before acting.
- Chat answers are not checked the way log reports are. In testing, both models stated wrong Windows event IDs
  with confidence, so look up IDs, CVEs and commands yourself.
- It sees only what you load, one log or incident at a time. Reports cover the first 12,000 characters of a log
  and follow-up questions the first 8,000.
- It cannot see SOCDesk's internal notes, because Viewers cannot.
- Conversations are not saved.
- Voice is English only and can mishear you, so check the question it prints. I have tested it with
  computer-generated speech, not yet with real voices.
- It does not replace a SIEM or an analyst.

## Tests

```bash
python3 -m unittest            # code tests, no model needed
python3 eval/run.py qwen3.5:4b # score a model on the sample logs (slow)
```

## What's next

- [x] Read SOCDesk incidents from the chat
- [x] Talk to it by voice
- [ ] Better ATT&CK technique matching
- [ ] "Analyze" button inside SOCDesk
- [ ] Simple web page
- [ ] Ask questions about your own notes

## Licence

Code: MIT. MITRE ATT&CK data: see [data/NOTICE](data/NOTICE). The AI model is
[Qwen3.5](https://ollama.com/library/qwen3.5) by Alibaba, run with [Ollama](https://ollama.com).
