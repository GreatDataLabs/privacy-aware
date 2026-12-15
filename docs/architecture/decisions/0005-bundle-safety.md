# ADR 0005: Verify bundles without automatic extraction

- Status: accepted
- Date: 2026-12-14

## Decision

`.ppass` is a ZIP container with a signed-content manifest. Core verification reads entries in
place, validates POSIX relative paths, rejects links, duplicate names, encryption, excess file
counts, oversized members/archives, and suspicious compression ratios, and hashes bounded
streams. It does not extract attachments.

## Consequences

The default avoids archive path traversal and overwrite risks. Applications that later expose
extraction must implement a separate explicit API with destination confinement.
