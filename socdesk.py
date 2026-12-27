"""Read incidents from SOCDesk. This file only signs in and reads; it never changes an incident."""
import http.client
import ipaddress
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from soc_triage import TriageError, clean

ENV_FILE = Path(__file__).parent / ".env"
OPTIONAL = {"Source": "source", "Detected by": "detectionSource", "Affected asset": "affectedAsset",
            "Source IP": "sourceIp", "Destination IP": "destinationIp", "Remediation notes": "remediationNotes"}


class SessionExpired(TriageError):
    pass


def settings():
    """Read SOCDESK_* from .env; real environment variables win."""
    values = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text().splitlines():
            key, separator, value = line.partition("=")
            if separator and key.strip().startswith("SOCDESK_"):
                values[key.strip()] = value.strip().strip("'\"")
    return {**values, **{k: v for k, v in os.environ.items() if k.startswith("SOCDESK_")}}


def check_url(url):
    """Return the API address, refusing any that would send the password over the network unencrypted."""
    try:
        parts = urllib.parse.urlsplit(url)
        host, _ = parts.hostname, parts.port  # reading the port checks it
    except ValueError:
        raise TriageError("SOCDESK_URL is not a valid address.") from None
    if parts.scheme not in ("http", "https") or not host:
        raise TriageError("SOCDESK_URL must start with https:// or, on this computer, http://localhost.")
    if parts.username is not None or parts.password is not None:
        raise TriageError("Do not put a login in SOCDESK_URL. Use SOCDESK_EMAIL and SOCDESK_PASSWORD.")
    if parts.scheme == "http" and not is_loopback(host):
        raise TriageError("SOCDESK_URL must use https:// unless SOCDesk runs on this computer, "
                          "because plain http would expose the password.")
    return url.rstrip("/")


def is_loopback(host):
    try:
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class NoRedirects(urllib.request.HTTPRedirectHandler):
    """urllib would send the token on to wherever a redirect points."""

    def redirect_request(self, *_):
        raise TriageError("SOCDesk redirected the request. Set SOCDESK_URL to its final address.")


def need(record, key, kind=str):
    """Return record[key], or explain that SOCDesk sent something unexpected."""
    value = record.get(key) if isinstance(record, dict) else None
    if not isinstance(value, kind) or isinstance(value, bool):
        raise TriageError(f"SOCDesk sent an unexpected reply: '{key}' is missing or malformed.")
    return value


def check_row(row):
    """Check the fields that one_line needs."""
    for key in ("id", "severity", "status", "title"):
        need(row, key)
    need(row, "referenceNumber", int)
    if row.get("assignee") is not None:
        need(need(row, "assignee", dict), "name")
    return row


def check_detail(incident):
    """Check the fields that describe needs."""
    check_row(incident)
    for key in ("type", "createdAt", "description"):
        need(incident, key)
    for key in OPTIONAL.values():
        if incident.get(key) is not None:
            need(incident, key)
    for technique in need(incident, "techniques", list):
        need(technique, "id")
        need(technique, "name")
    for comment in need(incident, "comments", list):
        need(need(comment, "author", dict), "name")
        need(comment, "content")
    return incident


class SOCDesk:
    def __init__(self):
        config = settings()
        self.url = check_url(config.get("SOCDESK_URL", "http://localhost:5000/api"))
        self.email = config.get("SOCDESK_EMAIL")
        self.password = config.get("SOCDESK_PASSWORD")
        if not (self.email and self.password):
            raise TriageError("Set SOCDESK_EMAIL and SOCDESK_PASSWORD in .env first. See the README.")
        self.token = None
        handlers = [NoRedirects]
        if self.url.lower().startswith("http:"):
            handlers.append(urllib.request.ProxyHandler({}))  # a proxy would see the password
        self.opener = urllib.request.build_opener(*handlers)

    def request(self, path, body=None):
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data = json.dumps(body).encode() if body else None
        try:
            with self.opener.open(urllib.request.Request(self.url + path, data, headers), timeout=15) as reply:
                answer = json.load(reply)
        except urllib.error.HTTPError as error:
            if error.code == 401 and self.token:
                raise SessionExpired("SOCDesk rejected the session.") from None
            try:
                with error:
                    message = str(json.load(error)["message"])
            except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
                message = "no details"
            for secret in (self.password, self.token):
                if secret:
                    message = message.replace(secret, "[hidden]")
            raise TriageError(f"SOCDesk said {error.code}: {clean(message)}") from None
        except (OSError, http.client.HTTPException) as error:
            raise TriageError(f"Cannot read from SOCDesk at {self.url}. Is it running? ({clean(error)})") from None
        except ValueError:
            raise TriageError(f"SOCDesk at {self.url} did not answer with valid JSON.") from None
        return need(answer, "data", dict)

    def login(self):
        session = self.request("/auth/login", {"email": self.email, "password": self.password})
        if need(need(session, "user", dict), "role") != "VIEWER":
            raise TriageError("For safety the chat only uses a SOCDesk account with the Viewer role.")
        token = need(session, "token")
        if not re.fullmatch(r"[\x21-\x7e]+", token):  # anything else cannot go in a header
            raise TriageError("SOCDesk sent an unexpected reply: 'token' is missing or malformed.")
        self.token = token

    def get(self, path):
        if self.token:
            try:
                return self.request(path)
            except SessionExpired:
                self.token = None
        self.login()
        return self.request(path)

    def incidents(self, search=""):
        """Return (incidents, checked, total). Without a search, leave out resolved ones.

        checked is how many SOCDesk sent and total how many it has; both include resolved ones."""
        query = {"limit": 100, **({"search": search} if search else {})}
        data = self.get("/incidents?" + urllib.parse.urlencode(query))
        found = [check_row(row) for row in need(data, "incidents", list)]
        total = need(need(data, "pagination", dict), "total", int)
        return [i for i in found if search or i["status"] != "RESOLVED"], len(found), total

    def incident(self, number):
        for row in self.incidents(f"INC-{number}")[0]:
            if row["referenceNumber"] == number:
                data = self.get(f"/incidents/{urllib.parse.quote(row['id'], safe='')}")
                return check_detail(need(data, "incident", dict))
        raise TriageError(f"There is no incident INC-{number}.")


def one_line(incident):
    owner = (incident.get("assignee") or {}).get("name", "nobody")
    return clean(f"INC-{incident['referenceNumber']}  {incident['severity']:<8}  {incident['status']:<13}  "
                 f"{incident['title']}  (assigned to {owner})")


def describe(incident):
    """Plain text of an incident, for the screen and for the model."""
    lines = [one_line(incident), f"Type: {incident['type']}", f"Created: {incident['createdAt']}"]
    for label, key in OPTIONAL.items():
        if incident.get(key):
            lines.append(f"{label}: {incident[key]}")
    lines += [f"ATT&CK: {t['id']} {t['name']}" for t in incident["techniques"]]
    lines += ["", incident["description"]]
    if incident["comments"]:
        lines += ["", "Comments:"] + [f"- {c['author']['name']}: {c['content']}" for c in incident["comments"]]
    return clean("\n".join(lines))
