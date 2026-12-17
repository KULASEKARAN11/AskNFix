# AskNFix 2.0 | Implementation record and interview notebook

## Current state

- **Last reviewed** — 2026-12-18. Existing Git repository on main with guides and Maven Wrapper, no commits or application sources at baseline.
- **Verified** — M0.1 compiles and starts the Spring test context. No web server, database or ticket logic yet.
- **Run and verify** — From the project root with JDK 25 and dependency access on first use, run `./mvnw test`. Expect one passing test. Java 21 runtime untested.
- **Next step** — M0.2 model OPEN, ASSIGNED and RESOLVED in plain Java.

## Maintenance instructions for Codex

After meaningful work, update the current state and relevant sections below. Keep a single current explanation per feature. Amend it when behavior changes, then append one concise dated history entry. Group small related edits. Preserve important decisions and superseded approaches in history. Use repository-relative links, class and method names, migration filenames and test names. Avoid brittle line numbers.

Use plain English suitable for someone relearning Java. Define unfamiliar terms and explain the mechanism behind each important annotation or framework behavior. Write enough detail to answer follow-up questions without reopening the entire chat. Keep code excerpts short. Omit fields that do not apply.

Use **Verified** only for behavior directly exercised by a recorded passing check. Use **Implemented, unverified** for code present without a relevant successful check, **Partial** for incomplete work and **Blocked** for an obstacle. Limit claims to the tested scope. If an older check no longer covers changed behavior, mark the affected claim unverified until checked again.

At each milestone, compare this file with the current code and tests, consolidate repetition, correct stale statements and update the interview summary. Record confirmed work by the developer and Codex-assisted work accurately when known. Leave authorship unspecified when unclear.

## Technology inventory

List technologies actually used. Distinguish configured dependencies from features that exercise them. Include build tools, language features, frameworks, libraries, databases, testing and deployment tools as they appear.

| Technology and version if known | Where used | Problem solved and how it works | Alternative and trade-off | Evidence |
| --- | --- | --- | --- | --- |

| Maven 3.9.16 | [Wrapper](.mvn/wrapper/maven-wrapper.properties) | Pins build tool version | System Maven varies | ./mvnw -v |
| OpenJDK 25.0.5.1 targeting 21 | [Build](pom.xml) | Compile for Java 21 | Running on 21 would also test runtime compatibility | javap -verbose target/classes/in/asknfix/AskNFixApplication.class showed major 65 |
| Spring Boot 4.1.1 and JUnit Jupiter | [Build](pom.xml) | Start and test the application context | Plain JUnit suffices for isolated domain rules | contextLoads passed |

## Architecture and data flow

On normal launch the JVM calls [AskNFixApplication.main](src/main/java/in/asknfix/AskNFixApplication.java). SpringApplication.run builds the application context, the container managing application objects. @SpringBootApplication marks configuration, enables automatic setup based on available dependencies and scans this package and its children for components.

### M0.1 Startup — Verified in test context

[AskNFixApplicationTests.contextLoads](src/test/java/in/asknfix/AskNFixApplicationTests.java) uses @Test for JUnit discovery. @SpringBootTest asks Spring to find the application configuration and start the context before the empty method runs. Missing configuration can fail setup before the method starts. This does not exercise main directly or send HTTP requests.

Offline ./mvnw -o test failed loading SurefireReportParameters. ./mvnw -B -ntp test with dependency access passed 1 test, zero failures, errors or skips. A subsequent `./mvnw -o test` passed 1 test with zero failures, errors or skips.

Practice — Why is the test empty? Startup itself is the check. Does it prove ticket creation? No, that requires a separate behavior test. Trace the package hierarchy from the test to the configuration.


As implementation progresses, describe the current modules and their responsibilities. Trace one concrete request from input through authentication, controller, validation, service, transaction and storage to the response. Include only layers that exist. Show what happens on failure. Document table relationships, constraints, indexes, state transitions, authorization rules, asynchronous work and external dependencies when present.

## Feature study notes

Copy the following structure for each substantial feature, replacing the prompts. For small fixes, update the existing feature and history.

### Template only — feature name and verification status

- **Problem and behavior** — Who uses it, what they do and what observable result they get.
- **Follow the code** — Link the entry point, important methods, data changes and test. Walk through a synthetic example with actual inputs and outputs. Label illustrative examples clearly.
- **Concepts to learn** — Explain the relevant Java syntax, Spring annotations, framework behavior and SQL in context. Identify what would break if an important mechanism were removed.
- **Decision** — Why this approach fits, what alternative was considered, its trade-off and when to reconsider.
- **Failure path** — Describe a real edge case, authorization boundary, race or failure. Explain how the code handles it and what remains unsupported.
- **Proof** — Exact command, relevant test names, outcome and scope. Mention failures, skipped tests and checks still needed. Include a short reproducible demo when possible.
- **Interview practice** — Write one likely question with a concise spoken answer, one deeper follow-up with an answer and one small change to try independently.

For example, if concurrent claiming is implemented, explain exactly where two requests can overlap, which database condition chooses the winner, what happens to the losing transaction and which test checks the audit history. If only a single-threaded test exists, say that concurrent behavior remains unverified.

## Bugs, experiments and evidence

For significant bugs, capture the symptom, smallest reproduction, root cause, fix and regression test. For measurements, record the workload, environment, dataset size, baseline, change, result and limitations. Keep missing numbers unknown. Omit secrets, personal data and raw logs.

## Interview summary

Maintain this section as features become demonstrable. Keep proposals and unverified claims out of the pitch.

- **60–90 second explanation** — Problem, implemented architecture, hardest verified engineering decision, evidence and one limitation.
- **Decisions to defend** — Link three meaningful decisions to their feature notes when available.
- **Live demo** — Reproducible steps using synthetic data, including a failure case and expected state afterward.
- **Practice without Codex** — List small tasks to reproduce independently, such as explaining a failing test or changing one rule.
- **Resume evidence** — Draft only substantiated bullets. Include measurements only when the experiment is recorded.

## DeployForge handoff

When packaging exists, record the verified build and start commands, artifact or image, port, configuration names, database and migration requirements, readiness checks, smoke test and rollback limitations. Distinguish local packaging from an actual deployment.

## Change history

Append one row per meaningful change. Include partial work and failed attempts that affect the next session. Link an existing commit only if known. Never create a commit solely to obtain a reference.

| Date | Change and reason | Evidence and outcome | Remaining issue or next step |
| --- | --- | --- | --- |
| 2026-12-18 | Codex added M0.1 build, entry point, startup test and target ignore rule | Online test passed after offline plugin failure | Model ticket lifecycle |
