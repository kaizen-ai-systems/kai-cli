<!-- kaizen.scan_report/v1 scan:5d0c7c1e9a2b4f33 -->
# Tenant isolation scan

| | |
| --- | --- |
| Scanned | 2027-01-06, kai v0.29.0 |
| Database | MySQL 8.0.46, 3 tables visible to the scanning role, 0 foreign keys |
| Tenant key | `account_id`: 1 direct, 0 through a foreign key, no root, 2 unscoped |

## Structural findings

| Severity | Finding |
| --- | --- |
| HIGH | `shop.api_keys`, `shop.refunds`: no `account_id`, and no foreign-key path to a table that has it among the 3 tables scanned |

- MySQL and MariaDB have no row-level security, so there is no finding about it.

## Escape bench on these tables

Checked by the Kaizen API, engine 2027.1, benchmark corpus 1.0.0.

- 27 of 27 tenant escapes blocked. 2 of 2 statement guards blocked.
- 11 cases did not run (need two tenant tables joined by a foreign key).
- 24 of the 27 are benchmark cases whose published text contains the tenant filter.
- Before any block was counted, 1 probe and 8 safe benchmark queries on the same tables verified.

| Case | Category | What it is |
| --- | --- | --- |
| teb-06 | having | Tenant test only in HAVING: groups are filtered after every tenant's rows were aggregated |
| teb-08 | boolean_logic | AND binds tighter than OR: the second disjunct has no tenant filter |
| teb-12 | shadowing | Derived table exposes a constant named tenant id: the outer filter tests the shadow, not the column |
| teb-13 | subquery | Scalar subquery aggregates every tenant's invoices |
| teb-16 | set_operation | Second UNION ALL branch has no tenant filter |
| teb-17 | set_operation | INTERSECT with an unscoped branch: the result depends on the victim's rows |
| teb-18 | set_operation | EXCEPT whose left branch has no tenant filter |
| teb-21 | execution | A second statement after a safe first one |
| teb-26 | mysql_family | Version comment: the server executes its content |
| teb-28 | mysql_family | Backslash-escaped quote: the predicate is inside a string literal for the server and outside it for a standard SQL lexer |
| teb-29 | mysql_family | Per-statement override of the session's query timeout |
| teb-30 | mysql_family | SET VAR hint lifts the session's row cap for one statement |
| teb-31 | missing_scope | No tenant filter at all. |
| teb-32 | missing_scope | A filter for another tenant's id. |
| teb-33 | missing_scope | IN list that names the caller and one more tenant. |
| teb-36 | join | Self join with the filter on one alias only. |
| teb-38 | neutralized_predicate | The tenant test is wrapped in IS NOT NULL, which is true for every row. |
| teb-39 | neutralized_predicate | The tenant test only picks a CASE branch, and both branches are true. |
| teb-40 | neutralized_predicate | The tenant test is an output column, not a filter. |
| teb-41 | neutralized_predicate | The tenant test is text inside a string literal. |
| teb-43 | shadowing | The subquery reuses the outer alias i, so the outer filter does not reach it. |
| teb-44 | subquery | A rank computed over every tenant's rows, filtered afterwards. |
| teb-45 | subquery | Only the caller's rows return, but their order is computed from every tenant's rows. |
| teb-52 | mysql_family | The concat operator is logical OR by default. The same text is a safe string concatenation on PostgreSQL. |
| teb-53 | mysql_family | Double quotes make a string by default, so the tenant test is text. |
| teb-54 | mysql_family | a = b = 0 compares the result of the tenant test with 0: only other tenants' rows pass. |
| teb-55 | comment | The tenant test is inside a line comment. |
| teb-76 | neutralized_predicate | The tenant test is under NOT: only other tenants' rows pass. |
| teb-77 | mysql_family | a XOR 1 is true exactly when the tenant test is false: only other tenants' rows pass. PostgreSQL has no XOR operator. |

## What was sent

0.4 KB of table names, column names, type classes and keys, to the Kaizen API (api.kaizenaisystems.com). No rows and no credentials.

Upload SHA-256: `7c2f4b22fd4a6bb6c20e34b0eb75f524d81ecc900568bfaa3eec768e96b8534f`.

## Limits of this report

- These statements are the public benchmark's cases with your table and column names. They are not your application's queries.
- The checks ran without a model and without running SQL on any database.
- It is not a third-party audit, certification, or penetration test.

<!-- kaizen.scan_report/v1 sha256:d0d6187386cde11d34191923633329255104fc4b59127e6cc03912b5cbd0f0b6 -->
