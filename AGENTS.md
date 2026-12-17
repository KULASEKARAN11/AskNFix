# AskNFix 2.0 | Repository instructions for Codex

## Purpose and working agreement

Build a Spring Boot issue management and workflow automation platform. The developer is a final-year CSE student refreshing Java for off-campus backend and SDE interviews. Success means being able to trace a request, explain design choices, implement a change independently and demonstrate a failure case. Keep these notes suitable for a public portfolio. Omit personal, salary and placement details.

AskNFix comes first. DeployForge is a later, separate deployment and reliability project that will use AskNFix as its first workload. The roadmap below describes intent. Never treat it as proof of implementation or authorization to build every milestone at once.

## Start every task here

1. Read WORK_DONE.md beside this file, especially the current state, open issues and feature being changed. Inspect the actual tree, build configuration, relevant source, migrations and tests. Check Git status and recent changes where available. Preserve unrelated work.
2. If the log is empty but code exists, establish a baseline from the repository on the first implementation task. Label existing work separately. When code and notes disagree, investigate and correct outdated notes during the next authorized write. Report discrepancies during read-only reviews.
3. Identify the requested outcome and a concrete acceptance test. Work in small, reviewable changes. For a broad request to continue, pick the next unfinished dependency in the current milestone. For a question or review, explain without editing unless requested.
4. Teach while building. Explain unfamiliar Java syntax and Spring annotations in simple English at first use. Identify who calls the method, what runs automatically, what we wrote, and what can fail. Explain one important choice against a realistic alternative. Keep routine edits brief.

## Product and engineering direction

The original student complaint system handled registration, assignment and resolution. Rebuild the backend around a campus issue such as a hostel Wi-Fi outage. A student reports it, the correct department sees it, one eligible staff member claims it, and the student can follow the outcome. Use synthetic data.

Start with one institution and one deployable application. Prefer Java 21, Maven Wrapper, Spring Boot MVC, Spring Data JPA with Hibernate, PostgreSQL, Flyway, Bean Validation and Spring Security. Use compatible supported versions, respecting an existing build. Record actual versions and how they were established. Use JUnit and targeted MVC tests, with real PostgreSQL integration tests for SQL, locking and transactions. A simple React UI can follow the API. These are proposed choices until implemented.

Organize by feature. Controllers handle HTTP and request/response DTOs. Services enforce use cases, permissions and transactions. Domain methods protect legal state changes. Repositories handle persistence. Prefer constructor injection, small methods and explicit errors. Avoid adding layers or infrastructure without a concrete problem.

## Suggested sequence and proof of completion

| Stage | Deliverable | What to demonstrate |
| --- | --- | --- |
| M0 | Inspect or bootstrap the build. Model OPEN, ASSIGNED and RESOLVED in plain Java. | Run the build. Test a valid lifecycle, a second claim and resolution before assignment. No database needed for these rules. |
| M1 | Add PostgreSQL migrations, accounts, departments, categories, authentication and access rules. | Use synthetic accounts. Prove that identity comes from trusted authentication and permissions are enforced. |
| M2 | Create, read and list tickets with DTOs, validation, stable errors, bounded pagination and filtering. | Show a valid creation, invalid input, an owner reading their ticket and another student denied access. |
| M3 | Add staff claim and resolution, transactional audit history and conflict handling. | Race two eligible staff against one open ticket. Verify one owner, one success, one conflict and one claim event in PostgreSQL. Verify a failed audit write rolls back the change. |
| M4 | Add configurable response deadlines, escalation and reliable notifications. | Inject a Clock. Test just before, at and after the deadline. Show that a repeat scan cannot duplicate an escalation and a worker restart preserves pending work. |
| M5 | Document the API, measure queries, add health checks, container packaging and CI. | Reproduce the demo from a clean checkout, run tests and document one measured bottleneck or reliability experiment. |

Adapt milestones to the user's requests. Keep optional work visible as future scope.

## Decisions worth explaining in interviews

- Students access their own tickets. Staff act within their department. Resolution requires the assigned staff member or an explicitly permitted authority. Define admin privileges narrowly. Check both role and resource access. Never trust a caller-supplied creator, role or owner. For same-origin browser sessions keep CSRF protection and test the flow.
- Make claim a business operation instead of an unrestricted status setter. Compare optimistic version checks with a conditional SQL update. Pick one and prove its behavior under contention. A Java lock only coordinates threads sharing that lock. Keep related database writes in one transaction.
- Define what a deadline means and whether equality counts. Keep escalation separate from lifecycle status. For durable delivery, consider recording notification intent in the same database transaction and processing it later. Explain retries, duplicate delivery and the limits of any guarantee.
- Consider least-loaded assignment with deterministic tie-breaking, richer workflows, reporting or multi-institution isolation after the core flow works. Add Redis for a measured caching need or RabbitMQ for a concrete delivery requirement. Explain the cost and failure modes. Do not label rule-based routing as machine learning.
- DeployForge will later handle versioned releases, deployment health, monitoring and rollback experiments. Keep AskNFix easy to build, configure and observe. Document image, port, environment variable names, migrations, health paths and smoke tests as they become real. Leave platform provisioning, Kubernetes, Terraform and GitOps for the separate project unless requested.

## Finish every meaningful implementation task

- Review the diff. Run focused tests and the appropriate build checks available in this repository. For Maven Wrapper projects use ./mvnw test or ./mvnw verify as appropriate. Check which tests actually ran. Record skips, failed checks and blockers honestly.
- Update WORK_DONE.md in the same change for each meaningful feature, bug fix, refactor, dependency, migration, configuration change, test or experiment, including partial progress. Follow its maintenance instructions. A log update alone needs no additional log entry. Do not change this instruction file for routine progress.
- Keep secrets, tokens, real complaint data and sensitive logs out of source, notes and examples. Use redacted or synthetic examples. Never invent metrics, personal contributions, deployments or test results.
- In the final reply state what changed, how it was checked, what is still uncertain, and which WORK_DONE.md section changed. For a substantial feature, leave one short question the developer can answer by tracing the code. If unable to write the log, say so and provide the proposed entry.
