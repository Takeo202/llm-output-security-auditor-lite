# llm-output-security-auditor-lite

Minimal, zero-dependency Python CLI utility using the Python standard library (`re`, `json`, `sys`) to audit LLM responses for exposed API keys/tokens, HTML/script tags, suspicious links, and common prompt-injection or exfiltration patterns.

> **Need rule severity profiles, live risk scoring & instant browser inspection?**  
> Try the zero-install browser interface on **[AIANDIA LLM Output Security Auditor](https://www.aiandia.com/en/applications/auditeur-securite-sortie-ia/)**.

## Quick Start

```bash
python audit_output.py response.txt
