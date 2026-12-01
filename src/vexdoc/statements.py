"""VEX statement handling: RFC3339 stamps, purl products, status resolution
and the document review lifecycle.

Statements are resolved newest first, ambiguous timestamps are refused, and the
document lifecycle walks ``draft -> reviewed -> approved -> published ->
superseded`` one step at a time without ever mutating a rejected session.
"""

from __future__ import annotations

import calendar
import copy
import datetime
import re

STATUSES = ("not_affected", "affected", "fixed", "under_investigation")
STAGES = ("draft", "reviewed", "approved", "published", "superseded")
PURL_TYPES = frozenset({"pypi", "npm", "deb", "oci", "maven", "golang", "generic"})

_TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}\Z")
_PURL_TYPE = re.compile(r"[a-z][a-z0-9.+-]{0,31}\Z")
_QUAL_KEY = re.compile(r"[a-z][a-z0-9._-]{0,31}\Z")
_SEGMENT = re.compile(r"[A-Za-z0-9._~%+-]{1,128}\Z")
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
MAX_JUSTIFICATION = 200


def _text(value, what):
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("%s must be a non-empty string" % what)
    return value


def _whole(value, what):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("%s must be an integer" % what)
    return value


def parse_timestamp(text):
    """Return the UTC seconds of a canonical RFC3339 timestamp."""
    if not isinstance(text, str) or not _TS.match(text):
        raise ValueError("timestamp must look like 2026-01-01T00:00:00Z")
    year = int(text[0:4])
    month = int(text[5:7])
    day = int(text[8:10])
    hour = int(text[11:13])
    minute = int(text[14:16])
    second = int(text[17:19])
    if not 2020 <= year <= 2100:
        raise ValueError("timestamp year out of range")
    try:
        moment = datetime.datetime(year, month, day, hour, minute, second)
    except ValueError as exc:
        raise ValueError("timestamp must be a real calendar instant") from exc
    return calendar.timegm(moment.timetuple())


def parse_purl(text):
    """Split a package URL into its canonical components."""
    raw = _text(text, "purl")
    if not raw.startswith("pkg:"):
        raise ValueError("purl must start with pkg:")
    body = raw[4:]
    # The fragment/subpath part carries no matching semantics: ignore it.
    body, _, _ = body.partition("#")
    body, _, qualifier_text = body.partition("?")
    if not body:
        raise ValueError("purl is missing a type")
    if "@" in body:
        path, version = body.rsplit("@", 1)
        if not version:
            raise ValueError("purl version must not be empty")
    else:
        path, version = body, None
    segments = path.split("/")
    type_ = segments[0]
    name = segments[-1]
    namespace_parts = segments[1:-1]
    if not _PURL_TYPE.match(type_):
        raise ValueError("purl type must be lowercase")
    if type_ not in PURL_TYPES:
        raise ValueError("unknown purl type: %s" % type_)
    if not name or not _SEGMENT.match(name):
        raise ValueError("purl is missing a name")
    for part in namespace_parts:
        if not _SEGMENT.match(part):
            raise ValueError("bad purl namespace segment")
    namespace = "/".join(namespace_parts)
    qualifiers = {}
    if qualifier_text:
        for item in qualifier_text.split("&"):
            if not item:
                raise ValueError("empty purl qualifier")
            key, equals, value = item.partition("=")
            if not equals or not key or not value:
                raise ValueError("malformed purl qualifier")
            if not _QUAL_KEY.match(key):
                raise ValueError("purl qualifier keys are lowercase")
            if key in qualifiers:
                raise ValueError("duplicate purl qualifier: %s" % key)
            qualifiers[key] = value
    return {
        "type": type_,
        "namespace": namespace,
        "name": name,
        "version": version,
        "qualifiers": {key: qualifiers[key] for key in sorted(qualifiers)},
    }


def normalize_product(text):
    """Render a product in canonical purl form."""
    data = parse_purl(text)
    head = "pkg:" + data["type"] + "/"
    if data["namespace"]:
        head += data["namespace"] + "/"
    head += data["name"]
    if data["version"] is not None:
        head += "@" + data["version"]
    if data["qualifiers"]:
        head += "?" + "&".join(
            "%s=%s" % (key, data["qualifiers"][key]) for key in sorted(data["qualifiers"])
        )
    return head


def product_matches(pattern, product):
    """Return whether ``product`` satisfies a possibly wildcarded pattern."""
    want = parse_purl(pattern)
    have = parse_purl(product)
    if (want["type"], want["namespace"], want["name"]) != (
        have["type"],
        have["namespace"],
        have["name"],
    ):
        return False
    if want["version"] is not None and want["version"] != "*":
        if want["version"] != have["version"]:
            return False
    for key, value in want["qualifiers"].items():
        if have["qualifiers"].get(key) != value:
            return False
    return True


def validate_statement(statement):
    """Validate one VEX statement and return its normalized form."""
    if not isinstance(statement, dict):
        raise ValueError("statement must be a mapping")
    vuln = statement.get("vuln")
    if not isinstance(vuln, str) or not _CVE.match(vuln):
        raise ValueError("vulnerability id must be CVE-YYNN-NNNN")
    status = statement.get("status")
    if status not in STATUSES:
        raise ValueError("unknown statement status")
    timestamp = parse_timestamp(statement.get("timestamp"))
    product = normalize_product(statement.get("product"))
    justification = statement.get("justification")
    if status == "not_affected":
        if not isinstance(justification, str) or not justification.strip():
            raise ValueError("not_affected statements need a justification")
        if len(justification) > MAX_JUSTIFICATION:
            raise ValueError("justification is too long")
    elif justification is not None:
        raise ValueError("justification only applies to not_affected")
    return {
        "vuln": vuln,
        "product": product,
        "status": status,
        "timestamp": timestamp,
        "justification": justification,
    }


def resolve_status(statements, vuln, product):
    """Resolve the effective status for one vulnerability and product."""
    if not isinstance(statements, (list, tuple)):
        raise ValueError("statements must be a sequence")
    target = normalize_product(product)
    candidates = [
        item
        for item in statements
        if item["vuln"] == vuln and normalize_product(item["product"]) == target
    ]
    if not candidates:
        return None
    ordered = sorted(candidates, key=lambda item: item["timestamp"])
    latest_stamp = ordered[-1]["timestamp"]
    newest = [item for item in ordered if item["timestamp"] == latest_stamp]
    statuses = {item["status"] for item in newest}
    if len(statuses) > 1:
        raise ValueError("ambiguous status: conflicting statements at the same timestamp")
    latest = newest[0]
    return {"status": latest["status"], "timestamp": latest["timestamp"]}


def open_document(document):
    """Open a VEX document at the draft stage."""
    if not isinstance(document, dict):
        raise ValueError("document must be a mapping")
    ident = document.get("id")
    if not isinstance(ident, str) or not _ID.match(ident):
        raise ValueError("invalid document id")
    author = _text(document.get("author"), "author")
    if author != author.strip():
        raise ValueError("author must not carry surrounding whitespace")
    raw = document.get("statements")
    if not isinstance(raw, (list, tuple)) or not raw:
        raise ValueError("document needs statements")
    statements = [validate_statement(item) for item in raw]
    return {
        "id": ident,
        "author": author,
        "stage": "draft",
        "statements": statements,
        "reviews": [],
        "published_at": None,
        "replaced_by": None,
    }


def advance_document(session, stage, payload=None):
    """Return a new document session moved exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live document")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = session["stage"]
    current_index = STAGES.index(current)
    target_index = STAGES.index(stage)
    if target_index != current_index + 1:
        raise ValueError("document stages advance exactly one step forward")
    state = copy.deepcopy(session)
    if stage == "reviewed":
        reviewer = payload
        if not isinstance(reviewer, str) or not reviewer or reviewer != reviewer.strip():
            raise ValueError("reviewer must be a clean non-empty string")
        state["reviews"].append(reviewer)
    elif stage == "approved":
        if payload is not None:
            raise ValueError("approval takes no payload")
        if not state["reviews"]:
            raise ValueError("approval needs at least one review")
    elif stage == "published":
        epoch = _whole(payload, "publish epoch")
        if any(item["timestamp"] > epoch for item in state["statements"]):
            raise ValueError("statement is newer than the publish time")
        state["published_at"] = epoch
    else:
        replacement = payload
        if not isinstance(replacement, str) or not _ID.match(replacement):
            raise ValueError("replacement id is invalid")
        if replacement == state["id"]:
            raise ValueError("replacement id must differ from the document id")
        state["replaced_by"] = replacement
    state["stage"] = stage
    return state