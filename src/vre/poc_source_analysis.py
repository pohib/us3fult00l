"""Non-executing source behavior indicators for public PoC review."""
from __future__ import annotations

import re

_RULES: dict[str, tuple[tuple[str, str, str], ...]] = {
    "python": (
        (r"\b(eval|exec|compile)\s*\(", "dynamic_code", "Dynamic evaluation"),
        (
            r"\b(subprocess\.(run|Popen|call)|os\.(system|popen))\s*\(",
            "process_execution", "Operating-system process execution",
        ),
        (r"\b(socket|requests|httpx|urllib)\.", "network_io", "Network communication"),
        (
            r"\b(shutil\.(rmtree|move|copy)|os\.(remove|unlink|rename))\s*\(",
            "filesystem_mutation", "Filesystem mutation",
        ),
        (
            r"\b(pickle\.(load|loads)|yaml\.load|marshal\.loads)\s*\(",
            "unsafe_deserialization", "Potentially unsafe deserialization",
        ),
        (
            r"\b(os\.(setuid|setgid|chmod|chown))\s*\(",
            "privilege_or_permission_change", "Identity or permission change",
        ),
    ),
    "powershell": (
        (r"(?i)\b(Invoke-Expression|IEX)\b", "dynamic_code", "Dynamic evaluation"),
        (r"(?i)\b(Start-Process|Start-Job)\b", "process_execution", "Process execution"),
        (
            r"(?i)\b(Invoke-WebRequest|Invoke-RestMethod|New-Object\s+Net\.WebClient)\b",
            "network_io", "Network communication",
        ),
        (
            r"(?i)\b(Remove-Item|Clear-Content|Set-Content|Add-Content)\b",
            "filesystem_mutation", "Filesystem mutation",
        ),
        (
            r"(?i)\b(Set-ExecutionPolicy|Add-MpPreference)\b",
            "security_configuration_change", "Security configuration change",
        ),
    ),
    "bash": (
        (r"(?i)\b(bash\s+-c|sh\s+-c|eval)\b", "dynamic_code", "Dynamic shell evaluation"),
        (
            r"(?i)\b(curl|wget|nc|netcat|socat)\b",
            "network_io", "Network communication or transfer",
        ),
        (
            r"(?i)\b(rm\s+-rf|mkfs\.|dd\s+if=|shred\s+)",
            "destructive_filesystem", "Potentially destructive command",
        ),
        (
            r"(?i)\b(chmod\s+[0-7]*[4567][0-7]{2}|chown\s+)",
            "privilege_or_permission_change", "Permission or ownership change",
        ),
    ),
    "javascript": (
        (r"\b(eval|Function)\s*\(", "dynamic_code", "Dynamic JavaScript evaluation"),
        (
            r"\b(child_process|execSync|spawnSync|execFileSync)\b",
            "process_execution", "Process execution",
        ),
        (r"\b(fetch|axios|XMLHttpRequest)\b", "network_io", "Network communication"),
        (
            r"\b(fs\.(unlink|rm|writeFile|createWriteStream))\b",
            "filesystem_mutation", "Filesystem mutation",
        ),
    ),
    "typescript": (
        (r"\b(eval|Function)\s*\(", "dynamic_code", "Dynamic JavaScript evaluation"),
        (
            r"\b(child_process|execSync|spawnSync|execFileSync)\b",
            "process_execution", "Process execution",
        ),
        (r"\b(fetch|axios|XMLHttpRequest)\b", "network_io", "Network communication"),
        (
            r"\b(fs\.(unlink|rm|writeFile|createWriteStream))\b",
            "filesystem_mutation", "Filesystem mutation",
        ),
    ),
    "php": (
        (r"\b(eval|assert)\s*\(", "dynamic_code", "Dynamic PHP evaluation"),
        (
            r"\b(exec|system|shell_exec|passthru|proc_open)\s*\(",
            "process_execution", "Process execution",
        ),
        (
            r"\b(curl_exec|file_get_contents)\s*\(",
            "network_or_file_io", "Network or file read",
        ),
        (
            r"\b(file_put_contents|unlink|rmdir)\s*\(",
            "filesystem_mutation", "Filesystem mutation",
        ),
    ),
    "java": (
        (
            r"\b(Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\b",
            "process_execution", "Process execution",
        ),
        (
            r"\b(HttpClient|HttpURLConnection|URL\()",
            "network_io", "Network communication",
        ),
        (
            r"\b(Files\.delete|Files\.write|FileOutputStream)\b",
            "filesystem_mutation", "Filesystem mutation",
        ),
        (
            r"\b(ObjectInputStream\.readObject|XMLDecoder)\b",
            "unsafe_deserialization", "Potentially unsafe deserialization",
        ),
    ),
    "go": (
        (r"\b(exec\.Command|os/exec)\b", "process_execution", "Process execution"),
        (
            r"\b(http\.(Get|Post|Do)|net\.Dial)\b",
            "network_io", "Network communication",
        ),
        (
            r"\b(os\.(Remove|RemoveAll|WriteFile)|ioutil\.WriteFile)\b",
            "filesystem_mutation", "Filesystem mutation",
        ),
    ),
    "csharp": (
        (
            r"\b(Process\.Start|ProcessStartInfo)\b",
            "process_execution", "Process execution",
        ),
        (
            r"\b(HttpClient|WebClient|HttpWebRequest)\b",
            "network_io", "Network communication",
        ),
        (
            r"\b(File\.Delete|Directory\.Delete|File\.WriteAll)\b",
            "filesystem_mutation", "Filesystem mutation",
        ),
        (
            r"\b(Assembly\.Load|BinaryFormatter\.Deserialize)\b",
            "dynamic_code_or_deserialization", "Dynamic load or deserialization",
        ),
    ),
}

def analyze_source_behavior(source_code: str, language: str) -> dict[str, object]:
    """Return bounded line-level behavior indicators; this is not a safety verdict."""
    normalized = language.strip().lower()
    rules = _RULES.get(normalized)
    if rules is None:
        return {
            "status": "not_run",
            "findings": [],
            "summary": f"No behavior analyzer is registered for {language!r}.",
            "source_executed": False,
        }
    findings: list[dict[str, object]] = []
    seen: set[tuple[str, int]] = set()
    for pattern, category, summary in rules:
        for match in re.finditer(pattern, source_code):
            line = source_code.count("\n", 0, match.start()) + 1
            key = (category, line)
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "category": category,
                "line": line,
                "indicator": match.group(0)[:120],
                "summary": summary,
            })
            if len(findings) >= 100:
                break
        if len(findings) >= 100:
            break
    findings.sort(key=lambda item: (int(item["line"]), str(item["category"])))
    return {
        "status": "warning" if findings else "no_indicators_detected",
        "findings": findings,
        "summary": (
            f"Found {len(findings)} behavior indicators; manual review is required."
            if findings else
            "No configured behavior indicators were detected; this is not a safety proof.",
        ),
        "source_executed": False,
        "truncated": len(findings) >= 100,
    }
