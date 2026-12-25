# Contributing

Thank you for your interest in contributing to `storage-protect-airflow-provider`!

## Code Quality Rules

These rules mirror Apache Airflow community conventions so the project stays ready for potential
upstream incubation:

- Follow **Apache-2.0** licensing (`SPDX-License-Identifier: Apache-2.0`).
- Never use Python `assert` statements in production code under `src/`.
- Run `ruff check src tests`, `ruff format --check src tests`, `mypy src`, and `pytest` before
  opening a pull request.
- Never commit real hostnames, node names, tickets, credentials, or production logs. Use synthetic
  fixtures only.

## Generative AI Policy

In line with Apache Software Foundation guidance:

- Disclose any generative AI tooling used to co-author a pull request in the PR description.
- Review, understand, and locally test every submitted line. Human contributors remain fully
  responsible for copyright, licensing, and correctness.
- AI agents must not be listed as commit co-authors.
