"""Deterministic CVE evidence collection.

Sources (in parallel):
  * NVD 2.0 (description, CVSS, CWE, references)
  * GitHub Advisory Database
  * ProjectDiscovery Nuclei templates
  * GitHub code search
  * GitHub repository search / PoC files
  * Exploit-DB

No LLM is involved here. Every source is best-effort; one failing source never fails the run.
"""

from __future__ import annotations

import csv
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple

import requests
from bs4 import BeautifulSoup

from .config import settings
from .utils import truncate

USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
)
EXPLOITDB_CSV_URL = (
    "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
)
NUCLEI_RAW_BASE = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates"
NUCLEI_BRANCH = "main"
NUCLEI_CVE_DIRS = (
    "http/cves",
    "network/cves",
    "javascript/cves",
    "code/cves",
    "cloud/cves",
    "dns/cves",
    "headless/cves",
    "ssl/cves",
    "file/cves",
)
NUCLEI_REPO = "projectdiscovery/nuclei-templates"

NOISE_REPO_SUBSTRINGS = (
    "awesome",
    "mystars",
    "my-stars",
    "starlist",
    "star-list",
    "stars",
    "monitor",
    "dailycve",
    "daily-cve",
    "cve-list",
    "cvelist",
    "cve_list",
    "allcve",
    "all-cve",
    "cve-database",
    "cvedb",
    "watchlist",
    "newsletter",
    "feed",
    "digest",
    "exam-study",
    "study",
    "notes",
    "blog",
    "writeup-collection",
)
COMMON_EXPLOIT_FILE_HINTS = (
    "poc",
    "exploit",
    "cve",
    "rce",
    "sqli",
    "xss",
    "traversal",
    "shell",
)
TEXT_EXTENSIONS = {
    ".py",
    ".sh",
    ".rb",
    ".pl",
    ".php",
    ".js",
    ".ts",
    ".go",
    ".c",
    ".cpp",
    ".java",
    ".ps1",
    ".txt",
    ".md",
    ".yaml",
    ".yml",
    ".json",
    ".xml",
    ".http",
    ".rs",
}
BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".bmp",
    ".webp",
    ".svg",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".7z",
    ".rar",
    ".jar",
    ".war",
    ".class",
    ".exe",
    ".dll",
    ".so",
    ".bin",
    ".mp4",
    ".mov",
    ".mp3",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".pcap",
}

TRUNCATE = {
    "nvd": 7000,
    "advisory": 4000,
    "nuclei": 5000,
    "code": 5000,
    "repo": 5000,
    "exploitdb": 6000,
}
MAX_PAYLOAD_CHARS = 52000


@dataclass
class EvidenceItem:
    source: str
    title: str
    url: str
    kind: str
    content: str

    def public(self) -> dict:
        return {
            "source": self.source,
            "title": self.title,
            "url": self.url,
            "kind": self.kind,
        }


@dataclass
class GatherResult:
    items: List[EvidenceItem] = field(default_factory=list)
    source_counts: Dict[str, int] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)


LogFn = Callable[[str, str], None]
CancelFn = Callable[[], bool]


def _noop_log(_level: str, _message: str) -> None:
    return


def _noop_cancel() -> bool:
    return False


class GithubClient:
    """Small GitHub API helper that degrades gracefully on rate limits or a bad token."""

    def __init__(self, token: str, log: LogFn):
        self.token = token.strip()
        self.log = log
        self.token_valid = bool(self.token)
        self._lock = threading.Lock()

    def headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
        with self._lock:
            valid = self.token_valid
        if self.token and valid:
            headers["Authorization"] = f"Bearer {self.token}"
        if extra:
            headers.update(extra)
        return headers

    def get(self, url: str, *, timeout: int = 25, params: Optional[dict] = None,
            accept: Optional[str] = None) -> Optional[requests.Response]:
        extra = {"Accept": accept} if accept else None
        try:
            response = requests.get(
                url, headers=self.headers(extra), timeout=timeout, params=params
            )
        except requests.RequestException as exc:
            self.log("warn", f"GitHub request failed: {exc}")
            return None
        if response.status_code == 401 and self.token:
            with self._lock:
                if self.token_valid:
                    self.log(
                        "warn",
                        "GitHub token was rejected (401); continuing unauthenticated. "
                        "Code search will be skipped.",
                    )
                self.token_valid = False
            try:
                response = requests.get(
                    url, headers=self.headers(extra), timeout=timeout, params=params
                )
            except requests.RequestException:
                return None
        if response.status_code == 403 and "rate limit" in response.text.lower():
            self.log("warn", "GitHub API rate limit reached for this source.")
            return None
        if response.status_code >= 400:
            return None
        return response

    def get_json(self, url: str, **kwargs) -> dict:
        response = self.get(url, **kwargs)
        if response is None:
            return {}
        try:
            data = response.json()
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}


# --------------------------------------------------------------------------- #
# NVD + GitHub Advisory
# --------------------------------------------------------------------------- #


def fetch_nvd(cve: str, log: LogFn = _noop_log) -> List[EvidenceItem]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY", "").strip()
    if api_key and settings.allow_server_keys:
        headers["apiKey"] = api_key
    try:
        response = requests.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            headers=headers,
            params={"cveId": cve},
            timeout=30,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"NVD request failed: {exc}") from exc
    if response.status_code >= 400:
        raise RuntimeError(f"NVD returned HTTP {response.status_code}.")
    data = response.json()
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        return []
    cve_data = vulns[0].get("cve") or {}
    descriptions = [
        d.get("value", "")
        for d in cve_data.get("descriptions", [])
        if d.get("lang") == "en"
    ]
    description = descriptions[0] if descriptions else ""
    metrics = []
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for metric in cve_data.get("metrics", {}).get(key, []) or []:
            cvss = metric.get("cvssData") or {}
            metrics.append(
                f"{cvss.get('version', key)} {cvss.get('baseScore', '?')} "
                f"({cvss.get('baseSeverity', metric.get('baseSeverity', '?'))}) "
                f"vector {cvss.get('vectorString', 'n/a')}"
            )
    weaknesses = []
    for weakness in cve_data.get("weaknesses", []) or []:
        for desc in weakness.get("description", []) or []:
            if desc.get("value"):
                weaknesses.append(desc["value"])
    references = []
    for ref in cve_data.get("references", []) or []:
        url = ref.get("url", "")
        tags = ", ".join(ref.get("tags", []) or [])
        if url:
            references.append(f"{url}" + (f"  [{tags}]" if tags else ""))
    published = cve_data.get("published", "")
    modified = cve_data.get("lastModified", "")
    content = (
        f"CVE: {cve}\n"
        f"Published: {published}\nLast modified: {modified}\n"
        f"Description: {description}\n\n"
        f"CVSS:\n" + ("\n".join(f"- {m}" for m in metrics) or "- unknown") + "\n\n"
        f"CWE: {', '.join(dict.fromkeys(weaknesses)) or 'unknown'}\n\n"
        f"References:\n" + ("\n".join(f"- {r}" for r in references[:25]) or "- none")
    )
    return [
        EvidenceItem(
            "NVD",
            f"NVD record: {cve}",
            f"https://nvd.nist.gov/vuln/detail/{cve}",
            "cve_metadata",
            truncate(content, TRUNCATE["nvd"]),
        )
    ]


def fetch_github_advisory(
    cve: str, github: GithubClient, log: LogFn = _noop_log
) -> List[EvidenceItem]:
    data = github.get_json(
        "https://api.github.com/advisories",
        params={"cve_id": cve, "per_page": 5},
    )
    # The endpoint returns a JSON array, so get_json above intentionally only handles dicts.
    if not data:
        response = github.get(
            "https://api.github.com/advisories", params={"cve_id": cve, "per_page": 5}
        )
        if response is None:
            return []
        try:
            data = response.json()
        except ValueError:
            return []
    advisories = data if isinstance(data, list) else data.get("items", []) if isinstance(data, dict) else []
    items = []
    for advisory in advisories[:2]:
        ghsa = advisory.get("ghsa_id", "")
        summary = advisory.get("summary", "")
        severity = advisory.get("severity", "")
        cvss = (advisory.get("cvss") or {}).get("score")
        cwes = [str(c.get("cwe_id", c)) for c in advisory.get("cwes", []) or []]
        vulns = []
        for vuln in advisory.get("vulnerabilities", []) or []:
            package = vuln.get("package") or {}
            vulns.append(
                f"{package.get('ecosystem', '?')}/{package.get('name', '?')} "
                f"vulnerable: {vuln.get('vulnerable_version_range', '?')} "
                f"patched: {vuln.get('patched_versions', '?')}"
            )
        refs = [r.get("url", "") for r in advisory.get("references", []) or [] if r.get("url")]
        content = (
            f"GitHub Advisory: {ghsa}\n"
            f"Summary: {summary}\nSeverity: {severity}"
            + (f" (CVSS {cvss})" if cvss else "")
            + f"\nCWEs: {', '.join(cwes) or 'unknown'}\n"
            + ("Affected packages:\n" + "\n".join(f"- {v}" for v in vulns) if vulns else "")
            + "\n\nReferences:\n"
            + ("\n".join(f"- {r}" for r in refs) or "- none")
        )
        items.append(
            EvidenceItem(
                "GitHub Advisory",
                f"{ghsa or 'GitHub advisory'}: {summary[:100]}",
                advisory.get("html_url") or f"https://github.com/advisories/{ghsa}",
                "cve_metadata",
                truncate(content, TRUNCATE["advisory"]),
            )
        )
    return items


# --------------------------------------------------------------------------- #
# Nuclei
# --------------------------------------------------------------------------- #


def fetch_nuclei(
    cve: str, github: GithubClient, log: LogFn = _noop_log
) -> List[EvidenceItem]:
    parts = cve.split("-")
    year = parts[1] if len(parts) >= 2 and parts[1].isdigit() else ""
    if not year:
        return []
    for directory in NUCLEI_CVE_DIRS:
        url = f"{NUCLEI_RAW_BASE}/{NUCLEI_BRANCH}/{directory}/{year}/{cve}.yaml"
        try:
            response = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=15)
        except requests.RequestException:
            continue
        if response.status_code == 200 and "id:" in response.text:
            blob_url = (
                f"https://github.com/{NUCLEI_REPO}/blob/"
                f"{NUCLEI_BRANCH}/{directory}/{year}/{cve}.yaml"
            )
            return [
                EvidenceItem(
                    "Nuclei",
                    f"Nuclei template: {directory}/{year}/{cve}.yaml",
                    blob_url,
                    "nuclei_template",
                    truncate(response.text, TRUNCATE["nuclei"]),
                )
            ]
    # Fall back to code search scoped to the Nuclei repository.
    return _github_code_search(
        cve,
        github,
        repo=NUCLEI_REPO,
        source="Nuclei",
        kind="nuclei_template",
        limit=1,
        log=log,
    )


# --------------------------------------------------------------------------- #
# GitHub code + repos
# --------------------------------------------------------------------------- #


def _raw_url_from_blob(html_url: str) -> str:
    return (
        html_url.replace("https://github.com/", "https://raw.githubusercontent.com/", 1)
        .replace("/blob/", "/", 1)
    )


def _is_text_file(path: str) -> bool:
    ext = Path(path).suffix.lower()
    return ext not in BINARY_EXTENSIONS and (ext in TEXT_EXTENSIONS or ext == "")


def _is_noise_repo(full_name: str, description: str) -> bool:
    blob = f"{full_name} {description}".lower()
    return any(needle in blob for needle in NOISE_REPO_SUBSTRINGS)


def _is_likely_exploit_file(path: str, cve: str) -> bool:
    if not _is_text_file(path):
        return False
    low = path.lower()
    return cve.lower() in low or any(hint in low for hint in COMMON_EXPLOIT_FILE_HINTS)


def _github_code_search(
    cve: str,
    github: GithubClient,
    *,
    repo: Optional[str] = None,
    source: str = "GitHub",
    kind: str = "exploit_candidate",
    limit: int = 2,
    log: LogFn = _noop_log,
) -> List[EvidenceItem]:
    if not github.token or not github.token_valid:
        log("info", "GitHub code search skipped (no valid token).")
        return []
    query = f'"{cve}"' + (f" repo:{repo}" if repo else "")
    response = github.get(
        "https://api.github.com/search/code",
        params={"q": query, "per_page": str(max(limit * 3, 10))},
        accept="application/vnd.github.text-match+json",
    )
    if response is None:
        log("warn", "GitHub code search failed or was rate-limited.")
        return []
    try:
        data = response.json()
    except ValueError:
        return []
    items: List[EvidenceItem] = []
    for hit in data.get("items", []) or []:
        path = hit.get("path", "")
        repository = (hit.get("repository") or {}).get("full_name", "")
        if not _is_text_file(path) or (repository and _is_noise_repo(repository, "")):
            continue
        html_url = hit.get("html_url", "")
        try:
            raw = requests.get(
                _raw_url_from_blob(html_url), headers=github.headers(), timeout=20
            )
            raw.raise_for_status()
        except requests.RequestException:
            continue
        text = raw.text
        if cve.lower() not in text.lower() and cve.lower() not in path.lower():
            continue
        items.append(
            EvidenceItem(
                source,
                f"Code match: {repository}/{path}",
                html_url,
                kind,
                truncate(text, TRUNCATE["code"]),
            )
        )
        if len(items) >= limit:
            break
    return items


def _github_search_repos(cve: str, github: GithubClient) -> List[dict]:
    data = github.get_json(
        "https://api.github.com/search/repositories",
        params={"q": f'"{cve}" in:name,description,readme', "per_page": "40"},
    )
    items = data.get("items", []) or []
    cve_low = cve.lower()

    def key(repo: dict) -> Tuple[bool, int]:
        name = (repo.get("full_name") or "").lower()
        return (cve_low not in name, -int(repo.get("stargazers_count", 0) or 0))

    return sorted(items, key=key)


def _github_readme(owner: str, repo: str, github: GithubClient) -> str:
    response = github.get(
        f"https://api.github.com/repos/{owner}/{repo}/readme",
        accept="application/vnd.github.raw+json",
    )
    return response.text if response is not None else ""


def _github_default_branch(owner: str, repo: str, github: GithubClient) -> str:
    data = github.get_json(f"https://api.github.com/repos/{owner}/{repo}")
    return data.get("default_branch") or "main"


def _github_tree(owner: str, repo: str, branch: str, github: GithubClient) -> List[dict]:
    data = github.get_json(
        f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}",
        params={"recursive": "1"},
        timeout=30,
    )
    return data.get("tree", []) or []


def _github_raw_file(
    owner: str, repo: str, branch: str, path: str, github: GithubClient
) -> str:
    try:
        response = requests.get(
            f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}",
            headers={"User-Agent": USER_AGENT},
            timeout=20,
        )
        if response.status_code == 200:
            return response.text
    except requests.RequestException:
        pass
    return ""


def fetch_github_repos(
    cve: str,
    github: GithubClient,
    *,
    repo_limit: int = 3,
    files_per_repo: int = 3,
    log: LogFn = _noop_log,
) -> List[EvidenceItem]:
    items: List[EvidenceItem] = []
    kept = 0
    cve_low = cve.lower()
    for repo_info in _github_search_repos(cve, github):
        if kept >= repo_limit:
            break
        full_name = repo_info.get("full_name", "")
        if "/" not in full_name:
            continue
        description = repo_info.get("description", "") or ""
        if _is_noise_repo(full_name, description):
            continue
        owner, repo = full_name.split("/", 1)
        branch = _github_default_branch(owner, repo, github)
        readme = _github_readme(owner, repo, github)
        if cve_low not in f"{full_name}\n{description}\n{readme}".lower():
            continue
        tree = _github_tree(owner, repo, branch, github)
        cve_paths = [
            node.get("path", "")
            for node in tree
            if node.get("type") == "blob"
            and cve_low in node.get("path", "").lower()
            and _is_text_file(node.get("path", ""))
        ]
        hint_paths = [
            node.get("path", "")
            for node in tree
            if node.get("type") == "blob"
            and node.get("path", "") not in cve_paths
            and _is_likely_exploit_file(node.get("path", ""), cve)
        ]
        added = 0
        for path in cve_paths + hint_paths:
            if added >= files_per_repo:
                break
            text = _github_raw_file(owner, repo, branch, path, github)
            if not text:
                continue
            if cve_low not in path.lower() and cve_low not in text.lower():
                continue
            items.append(
                EvidenceItem(
                    "GitHub",
                    f"PoC file: {full_name}/{path}",
                    f"{repo_info.get('html_url', '')}/blob/{branch}/{path}",
                    "exploit_candidate",
                    truncate(text, TRUNCATE["repo"]),
                )
            )
            added += 1
        kept += 1
    return items


# --------------------------------------------------------------------------- #
# Exploit-DB
# --------------------------------------------------------------------------- #

_exploitdb_lock = threading.Lock()


def _exploitdb_csv() -> str:
    cache_dir = settings.runs_dir / ".cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_file = cache_dir / "files_exploits.csv"
    with _exploitdb_lock:
        if cache_file.exists() and time.time() - cache_file.stat().st_mtime < 86400:
            return cache_file.read_text(encoding="utf-8", errors="replace")
        response = requests.get(EXPLOITDB_CSV_URL, headers={"User-Agent": USER_AGENT}, timeout=45)
        response.raise_for_status()
        text = response.content.decode("utf-8", errors="replace")
        cache_file.write_text(text, encoding="utf-8")
        return text


def _clean_html(text: str) -> str:
    soup = BeautifulSoup(text, "html.parser")
    code_chunks = [
        node.get_text("\n", strip=True)
        for node in soup.select("pre, code")
        if node.get_text(strip=True)
    ]
    merged = soup.get_text("\n", strip=True)
    if code_chunks:
        merged += "\n\n--- CODE ---\n" + "\n\n".join(code_chunks)
    return re.sub(r"\n{3,}", "\n\n", merged).strip()


def fetch_exploitdb(cve: str, log: LogFn = _noop_log) -> List[EvidenceItem]:
    try:
        csv_text = _exploitdb_csv()
    except Exception as exc:
        log("warn", f"Exploit-DB index unavailable: {exc}")
        return []
    matched = [
        row
        for row in csv.DictReader(csv_text.splitlines())
        if cve.lower() in (row.get("codes", "") or "").lower()
    ]
    items = []
    for row in matched[:3]:
        edb_id = (row.get("id") or "").strip()
        if not edb_id:
            continue
        page_url = f"https://www.exploit-db.com/exploits/{edb_id}"
        try:
            page_text = _clean_html(
                requests.get(
                    page_url, headers={"User-Agent": USER_AGENT}, timeout=25
                ).text
            )
        except requests.RequestException as exc:
            page_text = f"Page fetch failed: {exc}"
        try:
            code = requests.get(
                f"https://www.exploit-db.com/download/{edb_id}",
                headers={"User-Agent": USER_AGENT, "Accept": "text/plain,*/*"},
                timeout=25,
            ).text
        except requests.RequestException as exc:
            code = f"Download failed: {exc}"
        title = (row.get("description") or f"Exploit-DB {edb_id}").strip()
        content = (
            f"EDB-ID: {edb_id}\nTitle: {title}\n"
            f"Type: {row.get('type', '')}\nPublished: {row.get('date_published', '')}\n\n"
            f"[PAGE]\n{page_text}\n\n[CODE]\n{code}"
        )
        items.append(
            EvidenceItem(
                "Exploit-DB",
                title,
                page_url,
                "exploit",
                truncate(content, TRUNCATE["exploitdb"]),
            )
        )
    return items


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #

SOURCE_LABELS = {
    "nvd": "NVD",
    "advisory": "GitHub Advisory",
    "nuclei": "Nuclei",
    "code": "GitHub code",
    "repo": "GitHub repos",
    "exploitdb": "Exploit-DB",
}


def gather_evidence(
    cve: str,
    *,
    github_token: str = "",
    log: LogFn = _noop_log,
    cancelled: CancelFn = _noop_cancel,
    max_items: Optional[int] = None,
) -> GatherResult:
    max_items = max_items or settings.max_evidence_items
    github = GithubClient(github_token, log)
    tasks = {
        "nvd": lambda: fetch_nvd(cve, log),
        "advisory": lambda: fetch_github_advisory(cve, github, log),
        "nuclei": lambda: fetch_nuclei(cve, github, log),
        "code": lambda: _github_code_search(cve, github, limit=3, log=log),
        "repo": lambda: fetch_github_repos(cve, github, log=log),
        "exploitdb": lambda: fetch_exploitdb(cve, log),
    }
    result = GatherResult()
    collected: Dict[str, List[EvidenceItem]] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {pool.submit(fn): key for key, fn in tasks.items()}
        for future in as_completed(futures):
            key = futures[future]
            if cancelled():
                break
            try:
                items = future.result() or []
            except Exception as exc:  # one source must never sink the run
                message = f"{SOURCE_LABELS.get(key, key)}: {exc}"
                result.errors.append(message)
                log("warn", f"Evidence source failed — {message}")
                items = []
            collected[key] = items
            result.source_counts[SOURCE_LABELS.get(key, key)] = len(items)
            log(
                "info",
                f"Evidence · {SOURCE_LABELS.get(key, key)}: {len(items)} item(s)",
            )

    order = ["nvd", "advisory", "nuclei", "code", "repo", "exploitdb"]
    seen_urls = set()
    for key in order:
        for item in collected.get(key, []):
            if item.url and item.url in seen_urls:
                continue
            if item.url:
                seen_urls.add(item.url)
            result.items.append(item)
            if len(result.items) >= max_items:
                break
        if len(result.items) >= max_items:
            break
    return result


def compose_evidence_payload(cve: str, items: List[EvidenceItem]) -> str:
    header = (
        f"CVE: {cve}\n"
        f"Collected: {datetime.now(timezone.utc).isoformat()}\n"
        f"Evidence items: {len(items)}\n\n"
    )
    blocks = []
    used = 0
    for index, item in enumerate(items, 1):
        block = (
            f"## Evidence [{index}] — {item.source} / {item.kind}\n"
            f"Title: {item.title}\nURL: {item.url}\n\n"
            f"Content:\n{item.content}\n"
        )
        if used + len(block) > MAX_PAYLOAD_CHARS:
            remaining = MAX_PAYLOAD_CHARS - used
            if remaining > 1000:
                blocks.append(block[:remaining] + "\n[PAYLOAD TRUNCATED]\n")
            break
        blocks.append(block)
        used += len(block)
    return header + "\n\n".join(blocks)


def write_evidence_file(path: Path, cve: str, items: List[EvidenceItem]) -> None:
    path.write_text(compose_evidence_payload(cve, items), encoding="utf-8")


def sources_table(items: Iterable[EvidenceItem], cve: str) -> str:
    low = cve.lower()
    rows = [
        "| # | Source | Kind | CVE in content | Title | URL |",
        "|---|--------|------|----------------|-------|-----|",
    ]
    for index, item in enumerate(items, 1):
        hit = "yes" if low in (item.content or "").lower() else "no"
        title = item.title.replace("|", "\\|")[:80]
        rows.append(f"| {index} | {item.source} | {item.kind} | {hit} | {title} | {item.url} |")
    return "\n".join(rows)
