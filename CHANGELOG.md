# Changelog

## 1.0.1 — maintenance candidate

- Default to English on first launch; restore one-click Español/English switching on the main window and persist the language choice. Existing preferences are preserved.

- Measure chart labels and legend dynamically to reduce overlap at different display scales.
- Reset historical scan-gap warnings when clearing an active, healthy session.
- Distinguish failed initial scans from gaps after a baseline is established.
- Remove unused settings controls and dispose explicitly owned fonts.
- No new permissions, dependencies, or network features.

## 1.0.0 — public release candidate

- Removed internal simulation controls and code. Monitoring uses local observations only.
- Preserved all real monitoring features from 0.9.4.

## 0.9.4 — initial public preview candidate

- Configurable automatic monitoring applies immediately when changed and saved.
- Stopping preserves history; starting a new session with events requires confirmation.
- Displays Windows Plug and Play problem codes for enumerated USB entries when available.
- Unknown names have a clear fallback; status unavailable is distinguished from a reported problem.
- Native system tray, local notifications, bilingual settings, private reports and session comparison inherited from 0.9.3.
- Small toolbar spacing fix.
