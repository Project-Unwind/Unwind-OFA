<div align="center">

<h1>🔐 Unwind OFA</h1>

<h3>One For Auth. One For All.</h3>

<p>
A passkey-first identity and security platform that provides secure authentication and account management across the Unwind ecosystem.
</p>

<p>
Built with <b>Next.js</b> ⚡ · <b>TypeScript</b> 🟦 · <b>WebAuthn</b> 🔑 · <b>Supabase</b> 🗄️
</p>

<p>
<a href="#-overview">Overview</a> ·
<a href="#-current-features">Features</a> ·
<a href="#-tech-stack">Tech Stack</a> ·
<a href="#-getting-started">Getting Started</a> ·
<a href="#-roadmap">Roadmap</a>
</p>

</div>

---

## 📚 Table of Contents

- [Overview](#-overview)
- [Current Features](#-current-features)
- [Tech Stack](#-tech-stack)
- [Architecture](#-architecture)
- [Getting Started](#-getting-started)
- [Available Scripts](#-available-scripts)
- [Security Principles](#-security-principles)
- [Roadmap](#-roadmap)
- [Contributing](#-contributing)
- [Vision](#-vision)
- [License](#-license)

---

## 🌟 Overview

Unwind OFA brings identity management, credential security, and application authentication together on a single, privacy-focused platform. It is the central identity provider for Unwind products.

The long-term vision consists of three major components:

| Component | Purpose | Status |
|---|---|---|
| 🪪 **Unwind Identity** | Centralized identity management and Single Sign-On (SSO) | 🚧 In progress |
| 🔒 **Unwind Vault** | Zero-knowledge encrypted password manager | 🗓️ Planned |
| 🔌 **Unwind Connect** | Integration layer that lets other Unwind apps authenticate users through OFA | 🗓️ Planned |

The platform prioritizes passkey-based authentication, secure account recovery, and a privacy-first architecture.

---

## ✨ Current Features

### 🔑 Authentication and Identity

- Passkey-based account registration and sign-in
- Fully passwordless authentication
- Email verification through secure verification links
- HTTP-only session cookies
- Session revocation and logout

### 🛡️ Passkey Security

- WebAuthn authentication powered by SimpleWebAuthn
- Platform authenticator support
- User verification enforcement
- Credential counter validation to detect cloned authenticators
- Server-side verification of registration and authentication responses

### 📧 Email Notifications

- Email verification
- Account registration confirmation
- Security notifications on successful sign-in
- Emergency account lockdown links

### 🚨 Emergency Account Protection

- One-click account lockdown through a secure email link
- Automatic revocation of all active sessions
- Authentication blocked while an account is locked

### 🔄 Account Recovery

- Email ownership verification
- Verification of an existing passkey
- Replacement passkey registration
- Removal of previous passkeys after successful recovery
- Session revocation during recovery
- Generation of ten one-time recovery codes
- Recovery-code hashes stored securely (plaintext codes are never stored)

> **📝 Note:** Recovery-code-based authentication for users who have lost all of their passkeys is planned but not yet implemented.

---

## 🧰 Tech Stack

| Layer | Technology |
|---|---|
| ⚡ Framework | Next.js |
| 🟦 Language | TypeScript |
| 🎨 UI | React (via Next.js) |
| 🗄️ Database | Supabase PostgreSQL |
| 🔑 Authentication | WebAuthn |
| 📦 Passkey Library | SimpleWebAuthn |
| ✅ Validation | Zod |
| 📧 Email Service | Brevo |

---

## 🏗️ Architecture

```mermaid
flowchart TD
    Client["Browser<br/>(Passkey / WebAuthn)"] --> Next["Next.js Application<br/>(TypeScript)"]
    Next --> UI["UI Layer<br/>React Components"]
    Next --> API["Server Layer<br/>Route Handlers"]
    API --> Auth["Auth Services<br/>SimpleWebAuthn + Zod"]
    API --> Mail["Brevo<br/>Transactional Email"]
    API --> DB[("Supabase PostgreSQL")]
    DB --> Users["Users"]
    DB --> Passkeys["Passkeys"]
    DB --> Sessions["Sessions"]
    DB --> Recovery["Recovery and Security"]
```

### 📁 Project Structure

```text
Unwind-OFA/
├── src/
│   ├── app/            # Next.js routes, layouts, and API route handlers
│   ├── components/     # Reusable UI components
│   ├── lib/            # Supabase clients, WebAuthn helpers, email, utilities
│   └── types/          # Shared TypeScript types
├── public/             # Static assets
├── .env.local          # Local environment variables (never committed)
├── next.config.ts
├── tsconfig.json
├── package.json
└── README.md
```

---

## 🚀 Getting Started

### 📋 Prerequisites

- [Node.js](https://nodejs.org/) (current LTS recommended)
- npm
- Git
- A [Supabase](https://supabase.com/) project
- A [Brevo](https://www.brevo.com/) account with a verified sender email

### 1️⃣ Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/Unwind-OFA.git
cd Unwind-OFA
```

### 2️⃣ Install Dependencies

```bash
npm install
```

### 3️⃣ Configure Environment Variables

Create a `.env.local` file in the project root:

```env
# App
NEXT_PUBLIC_APP_URL=http://localhost:3000

# Supabase
NEXT_PUBLIC_SUPABASE_URL=your_supabase_url
NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=your_supabase_publishable_key
SUPABASE_SECRET_KEY=your_supabase_secret_key

# WebAuthn
RP_NAME=Unwind OFA
RP_ID=localhost
EXPECTED_ORIGIN=http://localhost:3000

# Email (Brevo)
BREVO_API_KEY=your_brevo_api_key
BREVO_SENDER_EMAIL=your_verified_sender_email
BREVO_SENDER_NAME=Unwind OFA
```

> **⚠️ Important:** Variables prefixed with `NEXT_PUBLIC_` are exposed to the browser. Never give `SUPABASE_SECRET_KEY`, `BREVO_API_KEY`, or any other secret that prefix, and never commit environment files or credentials to version control.

### 4️⃣ Configure Supabase

1. Create a Supabase project.
2. Apply the database schema and SQL functions required by the application.
3. Keep the service-role (secret) key exclusively on the server.

The server uses the Supabase service-role client for privileged database operations.

### 5️⃣ Start the Development Server

```bash
npm run dev
```

### 6️⃣ Open the Application

| Service | Local URL |
|---|---|
| 🌐 Application | http://localhost:3000 |

> **💡 Tip:** WebAuthn requires a secure context. `localhost` is treated as secure for development, but production deployments must use HTTPS, and `RP_ID` and `EXPECTED_ORIGIN` must match your production domain.

---

## 🧪 Available Scripts

| Command | Description |
|---|---|
| `npm run dev` | 🛠️ Start the development server |
| `npm run build` | 📦 Create an optimized production build |
| `npm run start` | ▶️ Run the production build |
| `npm run lint` | 🧹 Lint the codebase |

---

## 🛡️ Security Principles

1. 🔑 **Passkey-first authentication:** WebAuthn instead of traditional passwords.
2. 🕵️ **Privacy by design:** Minimize exposure of sensitive authentication data.
3. 🍪 **Secure sessions:** Session tokens are protected with HTTP-only cookies.
4. ✅ **Server-side verification:** Challenges and credential responses are always verified on the server.
5. 🔐 **Recovery protection:** Multiple verification steps are required before credentials are replaced.
6. 🚨 **Emergency control:** Users can instantly lock down a compromised account.
7. 🗝️ **Secret management:** Privileged keys and credentials never reach client-side code.
8. 🟦 **Type-safe boundaries:** TypeScript and Zod validate data shapes at every trust boundary.

The planned Unwind Vault will introduce a separate zero-knowledge encryption architecture. Identity authentication alone will not automatically unlock the password vault.

---

## 🗺️ Roadmap

### ✅ Completed

- [x] Initial project setup
- [x] Migration to Next.js and TypeScript
- [x] Passkey-based registration
- [x] Passkey-based authentication
- [x] Email verification
- [x] Session management
- [x] Login security notifications
- [x] Emergency account lockdown
- [x] Existing-passkey account recovery
- [x] Replacement passkey registration
- [x] Recovery-code generation and secure storage

### 🔜 Planned

- [ ] Recovery using backup codes without an existing passkey
- [ ] Recovery code management interface
- [ ] OAuth 2.0 and OpenID Connect
- [ ] Single Sign-On for Unwind applications
- [ ] Unwind Connect integration SDK
- [ ] Zero-knowledge encrypted password vault
- [ ] Browser extension and autofill
- [ ] Advanced account security dashboard

---

## 🤝 Contributing

Contributions, ideas, and security feedback are welcome.

1. 🍴 Fork the repository and create a feature branch.
2. ✍️ Make your changes with clear, focused commits.
3. 🧪 Run `npm run lint` and `npm run build` before opening a pull request.
4. 📬 Open a pull request describing what changed and why.

**🔒 Found a security issue?** Please do not open a public issue. Contact the maintainers privately so it can be addressed responsibly.

---

## 🔭 Vision

Unwind OFA aims to become the central identity and security layer for the entire Unwind ecosystem. Instead of managing separate accounts across different applications, users will access every Unwind service through one secure identity.

<div align="center">

**One identity. One secure ecosystem. One for all.** 🚀

</div>

---

## 📄 License

License information will be added when the project's licensing model is finalized.

---

<div align="center">

*Built with ❤️ as part of the Unwind ecosystem.*

</div>
