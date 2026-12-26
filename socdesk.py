"""Read incidents from SOCDesk. This file only signs in and reads; it never changes an incident."""
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from soc_triage import TriageError, clean

ENV_FILE = Path(__file__).parent / ".env"


def settings():
    """Read SOCDESK_* from .env; real environment variables win."""
    values = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text().splitlines():
            key, separator, value = line.partition("=")
            if separator and key.strip().startswith("SOCDESK_"):
                values[key.strip()] = value.strip().strip("'\"")
    return {**values, **{k: v for k, v in os.environ.items() if k.startswith("SOCDESK_")}}


class SOCDesk:
    def __init__(self):
        config = settings()
        self.url = config.get("SOCDESK_URL", "http://localhost:5000/api")
        self.email = config.get("SOCDESK_EMAIL")
        self.password = config.get("SOCDESK_PASSWORD")
        if not (self.email and self.password):
            raise TriageError("Set SOCDESK_EMAIL and SOCDESK_PASSWORD in .env first. See the README.")
        self.token = None

    def request(self, path, body=None):
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data = json.dumps(body).encode() if body else None
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url + path, data, headers), timeout=15) as reply:
                return json.load(reply)["data"]
        except urllib.error.HTTPError as error:
            if error.code == 401 and self.token:  # the session expired
                self.token = None
                return self.get(path)
            try:
                message = json.load(error)["message"]
            except (ValueError, KeyError, TypeError):
                message = "no details"
            raise TriageError(f"SOCDesk said {error.code}: {clean(message)}")
        except (OSError, ValueError, KeyError) as error:
            raise TriageError(f"Cannot read from SOCDesk at {self.url}. Is it running? ({error})")

    def get(self, path):
        if not self.token:
            session = self.request("/auth/login", {"email": self.email, "password": self.password})
            if session["user"]["role"] != "VIEWER":
                raise TriageError("For safety the chat only uses a SOCDesk account with the Viewer role.")
            self.token = session["token"]
        return self.request(path)

    def incidents(self, search=""):
        """Return (incidents, total). Without a search, leave out resolved ones."""
        query = {"limit": 100, **({"search": search} if search else {})}
        data = self.get("/incidents?" + urllib.parse.urlencode(query))
        rows = [i for i in data["incidents"] if search or i["status"] != "RESOLVED"]
        return rows, data["pagination"]["total"]

    def incident(self, number):
        rows, _ = self.incidents(f"INC-{number}")
        for row in rows:
            if row["referenceNumber"] == number:
                return self.get(f"/incidents/{row['id']}")["incident"]
        raise TriageError(f"There is no incident INC-{number}.")


def one_line(incident):
    owner = (incident.get("assignee") or {}).get("name", "nobody")
    return clean(f"INC-{incident['referenceNumber']}  {incident['severity']:<8}  {incident['status']:<13}  "
                 f"{incident['title']}  (assigned to {owner})")


def describe(incident):
    """Plain text of an incident, for the screen and for the model."""
    lines = [one_line(incident), f"Type: {incident['type']}", f"Created: {incident['createdAt']}"]
    for label, key in (("Source", "source"), ("Detected by", "detectionSource"), ("Affected asset", "affectedAsset"),
                       ("Source IP", "sourceIp"), ("Destination IP", "destinationIp"),
                       ("Remediation notes", "remediationNotes")):
        if incident.get(key):
            lines.append(f"{label}: {incident[key]}")
    lines += [f"ATT&CK: {t['id']} {t['name']}" for t in incident["techniques"]]
    lines += ["", incident["description"]]
    if incident["comments"]:
        lines += ["", "Comments:"] + [f"- {c['author']['name']}: {c['content']}" for c in incident["comments"]]
    return clean("\n".join(lines))
