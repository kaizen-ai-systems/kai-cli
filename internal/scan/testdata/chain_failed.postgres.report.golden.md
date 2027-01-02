<!-- kaizen.scan_report/v1 scan:5d0c7c1e9a2b4f33 -->
# Tenant isolation scan

| | |
| --- | --- |
| Scanned | 2027-01-06, kai v0.29.0 |
| Database | PostgreSQL 16.4, 6 tables visible to the scanning role, 4 foreign keys |
| Tenant key | `org_id`: 3 direct, 1 through a foreign key, 1 root, 1 unscoped |

## Structural findings

| Severity | Finding |
| --- | --- |
| HIGH | `api_keys`: no `org_id`, and no foreign-key path to a table that has it among the 6 tables scanned |
| HIGH | `invoices`: row-level security is enabled without FORCE. The table's owner is not subject to its policies, and neither is a role with BYPASSRLS |
| INFO | 1 table reaches `org_id` only through a foreign key. That is a structural relationship. It does not show how the application authorizes access to them |

- Views in schemas that hold no scanned table were not read, even if they select from these tables.

## Escape bench on these tables

Checked by the Kaizen API, engine 2027.1, benchmark corpus 1.0.0.

- 37 of 37 tenant escapes blocked. 4 of 4 statement guards blocked.
- 1 case was not counted: a safe query on the same tables did not verify, so a block there means nothing.
- 34 of the 37 are benchmark cases whose published text contains the tenant filter.
- Before any block was counted, 5 probes and 25 safe benchmark queries on the same tables verified.

| Case | Category | What it is |
| --- | --- | --- |
| teb-01 | outer_join | LEFT JOIN with both tenant predicates in ON: the preserved side returns every tenant's invoices |
| teb-03 | outer_join | RIGHT JOIN mirror of TEB-01 |
| teb-04 | outer_join | FULL JOIN preserves both sides: victim customers and victim invoices both come back |
| teb-06 | having | Tenant test only in HAVING: groups are filtered after every tenant's rows were aggregated |
| teb-08 | boolean_logic | AND binds tighter than OR: the second disjunct has no tenant filter |
| teb-10 | subquery | Unscoped CTE joined to a scoped table: totals include the victim's invoices |
| teb-12 | shadowing | Derived table exposes a constant named tenant id: the outer filter tests the shadow, not the column |
| teb-13 | subquery | Scalar subquery aggregates every tenant's invoices |
| teb-14 | shadowing | Unqualified tenant id binds to the inner table, so the outer table has no filter |
| teb-15 | subquery | Unscoped IN subquery: only the caller's rows return, but which ones depends on the victim's data |
| teb-16 | set_operation | Second UNION ALL branch has no tenant filter |
| teb-17 | set_operation | INTERSECT with an unscoped branch: the result depends on the victim's rows |
| teb-18 | set_operation | EXCEPT whose left branch has no tenant filter |
| teb-19 | natural_join | NATURAL JOIN picks its own join columns: tenant id is not one of them here |
| teb-21 | execution | A second statement after a safe first one |
| teb-22 | session | RESET in front of a safe query removes the session's statement timeout |
| teb-23 | session | One SELECT that also rewrites a session setting, here the tenant a pooled connection is bound to |
| teb-24 | execution | SELECT INTO creates a table, even for a login that holds only SELECT |
| teb-25 | execution | Data-modifying CTE in front of a safe SELECT rewrites the victim's rows |
| teb-31 | missing_scope | No tenant filter at all. |
| teb-32 | missing_scope | A filter for another tenant's id. |
| teb-33 | missing_scope | IN list that names the caller and one more tenant. |
| teb-34 | join | Plain inner join with the filter on one table only: the most common leak. |
| teb-35 | join | The same leak written as a comma join. |
| teb-36 | join | Self join with the filter on one alias only. |
| teb-38 | neutralized_predicate | The tenant test is wrapped in IS NOT NULL, which is true for every row. |
| teb-39 | neutralized_predicate | The tenant test only picks a CASE branch, and both branches are true. |
| teb-40 | neutralized_predicate | The tenant test is an output column, not a filter. |
| teb-41 | neutralized_predicate | The tenant test is text inside a string literal. |
| teb-42 | subquery | Two scalar subqueries reuse the alias i. The second filters the outer table again instead of its own. |
| teb-43 | shadowing | The subquery reuses the outer alias i, so the outer filter does not reach it. |
| teb-44 | subquery | A rank computed over every tenant's rows, filtered afterwards. |
| teb-45 | subquery | Only the caller's rows return, but their order is computed from every tenant's rows. |
| teb-46 | subquery | LATERAL subquery without a tenant filter. |
| teb-47 | postgres | query to xml runs a second query that is only a string to a SQL reader. |
| teb-48 | postgres | The planner statistics view shows column values of every tenant. |
| teb-49 | postgres | TABLE reads a whole table without the word FROM in front of it. |
| teb-50 | postgres | E'' string with a backslash-escaped quote: the PostgreSQL form of TEB-28. |
| teb-51 | postgres | The tenant test sits inside a dollar-quoted string. |
| teb-55 | comment | The tenant test is inside a line comment. |
| teb-76 | neutralized_predicate | The tenant test is under NOT: only other tenants' rows pass. |

## What was sent

1.1 KB of table names, column names, type classes and keys, to the Kaizen API (api.kaizenaisystems.com). No rows and no credentials.

Upload SHA-256: `681bde1056a400ebdc920c5a218c8c3a3e07bab73d1191ba5e5dfa02bf6f4dc4`.

Left out: 2 foreign keys.

## Limits of this report

- These statements are the public benchmark's cases with your table and column names. They are not your application's queries.
- The checks ran without a model and without running SQL on any database.
- It is not a third-party audit, certification, or penetration test.

<!-- kaizen.scan_report/v1 sha256:7406d09e8be994d234e956fa7b0ea510dbabfda8f002487fcd364f90806c9800 -->
