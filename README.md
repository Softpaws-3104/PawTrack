# 🐾 PawTrack

### A privacy-focused personal activity tracking platform

PawTrack is an evolving personal software project designed to help users understand their digital habits by tracking desktop and browser activity, identifying usage patterns, and supporting more productive screen-time management.

Built with a privacy-first approach, PawTrack is being developed with local data storage, secure authentication, and user-controlled tracking.

> This project is under active development. The current release focuses on the backend foundation, database security, and API authentication. Desktop monitoring, browser integration, and the dashboard are planned development milestones.

---

## 🎯 Project Goals

- Understand desktop and browser usage patterns.
- Track active and idle time.
- Identify application and website usage.
- Support productive versus entertainment activity analysis.
- Keep activity data under local user control.
- Build security and privacy into the architecture.

## 🛠️ Technology Stack

| Component | Technology |
|---|---|
| Backend | Python |
| API framework | FastAPI |
| Database | SQLite |
| Authentication | Scoped bearer credentials |
| Security | Python HMAC and SHA-256 |
| Testing | Pytest |
| Development environment | Linux |

The frontend and monitoring components are planned.

## 🏗️ Current Architecture

```text
                  PawTrack
                     |
              Local API Server
              127.0.0.1:8765
                     |
              FastAPI Application
                     |
          Host / Origin Security
                     |
           Credential Authentication
                     |
             Scope Authorization
                     |
          +----------+----------+
          |                     |
      API Routes          Credential CLI
          |                     |
          +----------+----------+
                     |
                SQLite DB
                     |
          Credential Management
```

## 🔐 Security Features Implemented

- Localhost-only API binding.
- Strict Host and Origin validation.
- Scoped credential-based authentication.
- Secure credential generation.
- SHA-256 credential-secret hashing.
- Constant-time hash comparison.
- Credential expiration and revocation.
- Separate desktop, browser extension, and admin permissions.
- Protected credential provisioning through a local CLI.
- SQLite database file permissions.
- Transaction-safe database migrations.
- Throttled credential activity timestamps.
- Authentication failure handling.
- Automated security and regression tests.

## 🧪 Testing

Run the complete test suite:

```bash
.venv/bin/python -m pytest -v
```

Latest recorded regression result:

**109 tests passed.**

Security scanning is also performed with Gitleaks.

## ⚙️ Current Development Status

| Component | Status |
|---|---|
| Local API foundation | Implemented |
| Host and Origin security | Implemented |
| SQLite database foundation | Implemented |
| Credential generation | Implemented |
| Credential provisioning CLI | Implemented |
| Scoped API authentication | Implemented |
| Authentication hardening | Implemented |
| Audit logging | Planned |
| Abuse protection | Planned |
| Credential rotation | Planned |
| Desktop activity monitoring | Planned |
| Browser extension | Planned |
| Activity dashboard | Planned |

## 🗺️ Roadmap

1. Complete credential lifecycle and API security hardening.
2. Implement audit logging and abuse protection.
3. Develop desktop activity monitoring.
4. Develop browser activity monitoring.
5. Integrate local activity storage.
6. Build the productivity analytics dashboard.
7. Improve usability, documentation, and testing.

## 🔒 Privacy Principles

PawTrack is being designed around these principles:

- No keystroke recording.
- No password or form-data collection.
- No screenshot surveillance.
- No collection of webpage text or messages.
- Local-first data storage.
- User-controlled tracking.

## 🤝 Contributions

PawTrack is an evolving personal project. Feedback, suggestions, bug reports, and contributions are welcome.

If you have ideas to improve its architecture, security, usability, or functionality, feel free to open an issue or submit a pull request.

## 👨‍💻 Project Author

**Softpaws-3104**

GitHub: https://github.com/Softpaws-3104

---

*PawTrack — Understand your digital habits. Take control of your time.* 🐾
