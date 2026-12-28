# Changelog

All notable changes to **OffSec-Journal** are documented here.

This project uses a forward-looking release plan. Items under **Planned** or **Pipeline** are not implemented until they are moved into a released section.

## [Unreleased] - Organizer 2.x planning

### Direction

Evolve OffSec-Journal from a structured, Git-based cybersecurity research archive into a centralized, multi-user knowledge and document management platform while preserving the repository's existing research content and domain organization.

### Architecture decisions

- Build on the existing OffSec-Journal repository; do not replace the research archive with a clean-room project.
- Retain the existing knowledge domains: Labs, Offensive Security, Defensive Security, Malware Analysis, Threat Intelligence, Scripts and Tools, and Reports.
- Introduce a browser-based management interface backed by a central Flask application and versioned REST API.
- Use PostgreSQL for metadata, identity, permissions, workflow state, and audit records.
- Keep document bytes outside PostgreSQL behind a storage abstraction. Initial deployment will support local storage, with NAS and S3-compatible storage as the intended hybrid options.
- Support a shared repository and private team workspaces.
- Make categories and sections dynamically manageable rather than hard-coded.
- Enforce server-side role-based access control (RBAC), including workspace and section scoping.
- Defer AI-assisted features until a later release and suitable hardware is available.

### Access and approval model

- Viewer accounts require Admin authentication approval before access is activated.
- Contributor accounts require both Admin authentication approval and Editor authorization approval.
- Contributor permissions are restricted to the categories and sections assigned by an Editor.
- Admin approval does not automatically grant Editor or Admin privileges.
- Editors cannot bypass the Admin authentication approval stage.

### Distributed ingestion decisions

- A central server is the authority for validation, processing, classification, destination selection, and final storage.
- Upload-only node agents monitor configured local drop-zone directories and initiate uploads to the central server. The central server does not poll node filesystems.
- Nodes support LAN and remote connectivity.
- Node agents use authenticated submissions, a persistent local queue, retry/recovery, integrity checks, and resumable uploads.
- Central storage confirmation must be received before a node archives its source file.
- After confirmed durable storage, the node agent moves the original source file into its local processed/archive area. If confirmation is absent or archiving fails, the source remains available for retry/recovery.
- Nodes do not receive general repository browsing or cross-workspace access.

## Release pipeline

The following two releases are the current planned milestones. Scope may be adjusted as implementation and testing reveal dependencies.

## [2.0.0] - Planned: Platform foundation

### Planned

- Establish the application structure using a Flask app factory, configuration management, logging, and error handling.
- Add PostgreSQL integration, SQLAlchemy models, and database migrations.
- Implement local user registration, login, logout, and account lifecycle management.
- Implement Admin and Editor approval workflows for Viewer and Contributor access.
- Establish role and permission models with workspace/section scope enforcement.
- Add team and workspace foundations for shared and private team spaces.
- Add dynamic category and section management.
- Establish the document metadata model and storage abstraction.
- Provide the first browser-based repository interface and foundational API endpoints.
- Preserve and document migration paths from the existing repository structure.

### Acceptance criteria

- Unapproved accounts cannot access repository content.
- A Contributor cannot become active until both required approvals are recorded.
- A Contributor cannot access or submit to sections outside their assigned scope.
- Editors cannot approve the Admin authentication stage.
- Access checks are enforced by the backend, not merely by hiding UI controls.
- Existing repository content remains intact during the transition.

## [2.1.0] - Planned: Document management, processing, and distributed ingestion

### Planned

- Add browser-based file and folder operations: browse, upload, download, preview, rename, move, and delete.
- Add soft-delete/recycle-bin and restore workflows, plus document version and metadata history.
- Add storage adapters for local filesystem and configured network/object storage.
- Add centralized document extraction and content-based classification, configurable rules, review queues, and manual reassignment.
- Add search across indexed document metadata and extracted text.
- Add audit events for document, taxonomy, and ingestion operations.
- Add storage health checks, backup/restore procedures, and consistency checks.
- Add node registration, machine identity, scoped credentials, revocation, and node health reporting.
- Add per-node monitored-directory configuration and workspace/ingestion-policy assignment.
- Develop a lightweight upload-only node agent with file watching, file-stability checks, a persistent local queue, retry with backoff, checksums, idempotency, and resumable/chunked transfer.
- Validate node identity, upload scope, file size/type policy, and integrity centrally.
- Process, classify, and store ingested files on the central server. The node agent must not choose the final repository destination.
- Return an explicit durable-storage confirmation to the node agent. Only after confirmation will the agent archive the original source file locally.
- Add ingestion job status, attempt history, event logs, and operational visibility in the web UI.
- Test interrupted transfers, offline nodes, revoked credentials, duplicate submissions, and archive failures.

### Acceptance criteria

- Users can only list, preview, download, modify, or delete documents they are authorized to access.
- Deleting a category or section cannot silently delete its documents.
- Storage backend changes do not break logical document references.
- Classification uncertainty routes documents to review instead of silently filing them incorrectly.
- Backup and restore tests demonstrate recovery of metadata and associated file content.
- A node can submit only to its authorized ingestion scope and cannot browse or retrieve the central repository through its ingestion credentials.
- Interrupted transfers can resume without corrupting the stored file; repeated submissions are handled idempotently within the configured deduplication scope.
- Source files remain in the drop zone until durable central storage confirmation, and are archived only after that confirmation.
- A revoked node credential cannot initiate new uploads.

## Later roadmap (not committed to a release)

- AI-assisted search, summarization, tagging, and knowledge retrieval after suitable compute hardware is available.
- Additional identity providers and enterprise authentication options.
- High availability and horizontal scaling beyond the initial single-central-instance deployment.
- Expanded analytics and operational dashboards.

## Existing repository baseline

The repository currently provides a structured cybersecurity research archive with domain areas for Labs, Offensive Security, Defensive Security, Malware Analysis, Threat Intelligence, Scripts and Tools, and Reports. Its README documents the repository scope, documentation approach, tools and technologies, and responsible-use disclaimer.

The Organizer 2.x platform capabilities above are planned work; they should not be interpreted as already shipped functionality.

---

## Changelog maintenance

For each release:

1. Move completed items from the relevant Planned section into a dated released section.
2. Record user-visible additions, changes, fixes, and security-relevant updates.
3. Keep future work under the release pipeline.
4. Update acceptance criteria and version links when releases are tagged.
