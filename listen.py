"""Turn speech into text on this computer. voice.py runs this with its own Python.

Each line on stdin is how many seconds to wait for speech (0 means forever). The answer is one line of text,
empty if nobody spoke. The microphone is open only during that time, and no audio is saved.
"""
import os
import subprocess
import sys
from pathlib import Path

import numpy as np
from faster_whisper import WhisperModel
from faster_whisper.vad import VadOptions, get_speech_timestamps

MODEL = Path.home() / ".local/share/triage-listen/whisper"
MIC = ["pw-cat", "--record", "--raw", "--rate", "16000", "--channels", "1", "--format", "s16", "-"]
RATE = 16_000
BLOCK = RATE // 4        # samples read at a time
PAUSE = 5                # quiet blocks that end a sentence
LONGEST = 30 * 4         # blocks in one question
WORDS = "Initiate Triage. SUID, Nmap, SSH, SYN flood, SIEM, MITRE ATT&CK, CVE, XSS, SQL injection, SOCDesk, incident."


def has_speech(blocks):
    return bool(get_speech_timestamps(np.concatenate(blocks), VadOptions(min_speech_duration_ms=150)))


def record(wait):
    """Return the next thing said, or None if nobody speaks for `wait` seconds."""
    parent = os.getppid()
    blocks, started = [], False
    mic = subprocess.Popen(MIC, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        waited = 0
        while os.getppid() == parent:  # never keep listening after the chat is gone
            data = mic.stdout.read(BLOCK * 2)
            if len(data) < BLOCK * 2:
                sys.exit("The microphone stopped.")
            blocks.append(np.frombuffer(data, np.int16).astype(np.float32) / 32768)
            speaking = has_speech(blocks[-PAUSE:])
            if started:
                if not speaking or len(blocks) >= LONGEST:
                    return np.concatenate(blocks)
            elif speaking:
                started = True
            else:
                waited += 1
                blocks = blocks[-PAUSE:]
                if wait and waited >= wait * 4:
                    return None
        sys.exit()
    finally:
        mic.kill()
        mic.wait()


def main():
    model = WhisperModel(str(MODEL), compute_type="int8", cpu_threads=min(6, os.cpu_count() or 1))
    print("ready", flush=True)
    for line in sys.stdin:
        audio, text = record(float(line)), ""
        if audio is not None:
            parts, _ = model.transcribe(audio, language="en", beam_size=1, initial_prompt=WORDS)
            text = " ".join("".join(part.text for part in parts).split())
        print(text, flush=True)


if __name__ == "__main__":
    main()
