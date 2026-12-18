| Weakness class | Marked issues | Detected | Recall |
|---|---:|---:|---:|
| CORS | 1 | 1 | 100% |
| Certificate validation disabled | 9 | 5 | 56% |
| Code / executable injection | 1 | 1 | 100% |
| Connection-string injection | 3 | 3 | 100% |
| Cookie / header injection | 5 | 4 | 80% |
| Cross-site scripting | 16 | 15 | 94% |
| Debug / trace / error disclosure | 5 | 4 | 80% |
| ECB mode | 8 | 4 | 50% |
| Hard-coded / empty credentials | 11 | 6 | 55% |
| Hardening switches (ASP.NET / IIS / WCF) | 23 | 23 | 100% |
| Insecure LDAP bind | 2 | 2 | 100% |
| Insecure cookie flags | 9 | 8 | 89% |
| Insecure deserialization | 4 | 2 | 50% |
| Insecure randomness | 1 | 1 | 100% |
| LDAP injection | 12 | 12 | 100% |
| Legacy password storage | 3 | 1 | 33% |
| Log injection | 3 | 3 | 100% |
| OS command injection | 14 | 12 | 86% |
| Open redirect | 6 | 3 | 50% |
| Path traversal | 14 | 14 | 100% |
| RSA PKCS#1 v1.5 padding | 1 | 1 | 100% |
| ReDoS | 6 | 6 | 100% |
| Request validation disabled | 3 | 3 | 100% |
| SQL injection | 41 | 29 | 71% |
| SSRF / network target injection | 14 | 13 | 93% |
| Small RSA key | 1 | 1 | 100% |
| Unrestricted upload | 9 | 5 | 56% |
| Unsafe reflection | 3 | 1 | 33% |
| User-chosen algorithm | 1 | 1 | 100% |
| ViewState MAC disabled | 2 | 2 | 100% |
| ViewState not encrypted | 2 | 2 | 100% |
| WCF security disabled | 4 | 4 | 100% |
| Weak PBKDF2 | 4 | 3 | 75% |
| Weak hash | 10 | 4 | 40% |
| Weak password / lockout policy | 6 | 4 | 67% |
| XPath injection | 1 | 1 | 100% |
| XXE | 3 | 0 | 0% |
| **Total (excluding bulk files)** | **261** | **204** | **78%** |

Bulk stress files: OS command injection 2,583/2,583, Path traversal 2,591/2,591, SQL injection 1,506/1,506.

Safe look-alikes (CTSECNONISSUE) flagged: 0 of 5.
