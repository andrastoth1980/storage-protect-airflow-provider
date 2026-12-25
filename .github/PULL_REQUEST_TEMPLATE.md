<!--
SPDX-License-Identifier: Apache-2.0

Do not report security vulnerabilities in a pull request. See SECURITY.md.
Do not include credentials, internal names, addresses or production logs.
-->

## What does this change, and why?

<!-- Link the related issue, if there is one. -->

## How was it tested?

<!-- Airflow and Python versions. State whether it was tested with synthetic data only or with a real
Storage Protect server (version, transport). -->

---

##### Was generative AI tooling used to co-author this PR?

- [ ] Yes (name the tool below)
- [ ] No

<!-- If yes, add the line: Generated-by: [Tool name and version]
Do not list an AI tool as commit co-author. You must have reviewed, understood and tested every
line, and you must have the right to submit it under the Apache License 2.0. See CONTRIBUTING.md and
https://www.apache.org/legal/generative-tooling.html -->

---

##### Checklist

- [ ] `ruff check src tests` and `ruff format --check src tests` pass
- [ ] `mypy src` passes
- [ ] `pytest` passes, and new behavior has tests
- [ ] There is no `assert` statement in `src/`
- [ ] New files have the SPDX license header
- [ ] Test data is synthetic: no real names, addresses, credentials or logs
- [ ] An unrecognized server response is an error, never an empty result or a success
- [ ] `README.md` describes the changed behavior
